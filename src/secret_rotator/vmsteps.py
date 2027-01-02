"""The core step vm.start, and what the executor does with a VM that may be off (design ruling D3 of
slice 061, D2 of Ansible slice 060): a step on such VMs names them (Step.vms), every plan with one
starts with a vm.start of each (plan.build), the executor has the VM up whenever such a step or its
undo runs, and it shuts the VM down again once the plan's run or abort ends if the plan started it.
A VM it cannot shut down stays the rotator's: its record stands in the run state (state.LeftUp)
until it is down, and every plan with a step on it and every nightly run tries again (shut_down).
A VM is reached through the PVE cluster, never over SSH to itself, whose host certificate lapses
while it is off: SSH as ansible to a PVE node, `sudo -n pvesh` there to find which node the VM is
on, and `sudo -n qm` on that node to ask whether it runs and since when, to start it, to ping its
guest agent, to run a command in the VM through it (Pve.guest_exec) and to shut it down. The node is
looked up at each use: a VM moves between nodes. A start and a shutdown go by the node's own answer,
since the cluster's list has the state the node last reported, up to ten seconds ago. The nodes are
the Ansible inventory's (inventory), read at each lookup too: while it does not name them, a lookup
fails as with no node answering. A VM the cluster does not list is absent, as a scratch VM is while
the scratch stack does not exist, unless the list holds a VM without its name, as PVE lists those of
a node that is offline: it then shows no VM absent."""

import datetime
import json
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from secret_rotator.ansiblesteps import Ran
from secret_rotator.inventory import InventoryError, read
from secret_rotator.model import Context, NoAnswer, Step, StepFailed, failure, wait
from secret_rotator.openbao import OpenBao, OpenBaoError
from secret_rotator.sshsteps import Ssh
from secret_rotator.state import LeftUp, State

# The dev cluster's one VM, off by default (Ansible terraform/prd/vms.tf: on_boot = false).
DEV_VM = "srvk8sdev"
RESOURCES = (
    "sudo",
    "-n",
    "pvesh",
    "get",
    "/cluster/resources",
    "--type",
    "vm",
    "--output-format",
    "json",
)
# Past it qm forces the guest off, as Ansible update-k8s.yml's cold cycle does.
SHUTDOWN_TIMEOUT = 300  # seconds
PVE_BOUND = SHUTDOWN_TIMEOUT + 60  # seconds: an ssh call to a node, a qm shutdown included
BOOT_BOUND, BOOT_POLL = 900, 10  # seconds: a boot of microk8s and microceph
# Seconds a VM the plan started has answered without a break before a step uses it: MicroK8s renews
# its certificates twice after a boot and restarts the apiserver each time. The second restart comes
# once the apiserver has answered already, and takes it away for up to 36 s.
STEADY = 60
RUNNING, STOPPED = "running", "stopped"
QM_BOUND = 60  # seconds qm waits for a command in a VM
GUEST_BOUND = 50  # seconds timeout(1) lets the command run in the VM, within QM_BOUND
TIMED_OUT = 124  # timeout(1)'s exit code
# Where a VM runs (location_name) that the cluster does not list, or that an undo leaves out.
ABSENT = "absent"
# A VM's uptime is read on its node and dated here once the answer has come: a VM reads as started
# that much later than it was.
UPTIME_LAG = datetime.timedelta(seconds=60)


def started_name(guest: str) -> str:
    """The staging name that records that the plan started the VM: staged before its qm start,
    dropped once the executor has shut it down again, or has it recorded as left up."""
    return f"vm.start:{guest}:started"


def location_name(guest: str) -> str:
    """The staging name of where the VM runs, `<node>/<vmid>` (`pve/919`), or ABSENT: staged by
    its vm.start, in each run or abort before the first step on the VM, for the steps on it
    (Ansible slice 060's ruling A1: the key rotation's playbook takes it as an extra var). ABSENT
    too for an undo that runs without the VM, which did not come up (Step.undo_skips)."""
    return f"vm.start:{guest}:location"


@dataclass(frozen=True)
class Guest:
    """A VM of the PVE cluster. The cluster's list (Pve.find) has its status and uptime as its node
    last reported them, up to ten seconds ago; the node itself (Pve.live) has them as they are."""

    name: str
    node: str  # the PVE node it is on
    vmid: int
    status: str  # running, stopped
    uptime: int  # seconds since it was started; 0 for one that does not run

    def started_since(self, when: datetime.datetime, now: datetime.datetime) -> bool:
        """Whether it was started after when, going by its uptime, read now."""
        return now - datetime.timedelta(seconds=self.uptime) > when + UPTIME_LAG


class Unnamed(StepFailed):
    """The PVE cluster's list does not name the VM and holds VMs without their names: the VM may be
    one of them."""


class Unreached(StepFailed):
    """qm did not answer for a command in a VM: the VM is down, its guest agent does not run, or the
    PVE node was not reached or lost."""


def said(ran: Ran, bound: int) -> str:
    """How a command ended that did not exit 0, with its output's last line."""
    if ran.code is None:
        return f"did not finish within {bound} s"
    output = ran.output.strip()
    return f"exited {ran.code}" + (f": {output.splitlines()[-1]}" if output else "")


def _answer(output: str) -> dict | None:
    """The JSON answer of a qm guest exec, which qm prints pretty from a line of its own; ssh merges
    in what sudo and qm warn on stderr."""
    start = re.search(r"^\{", output, re.MULTILINE)
    if start is None:
        return None
    try:
        answer, _ = json.JSONDecoder().raw_decode(output, start.start())
    except ValueError:
        return None
    return answer if isinstance(answer, dict) else None


class Pve:
    """The PVE cluster as the rotator reaches it: over SSH as ansible to a node, sudo -n there. Its
    sleep and clock pace the wait for a VM it started."""

    def __init__(
        self,
        ssh: Ssh | None = None,
        *,
        inventory: Path | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.ssh = ssh or Ssh(bound=PVE_BOUND)
        self.inventory = inventory  # the Ansible inventory that names the nodes
        self.sleep = sleep
        self.clock = clock

    def nodes(self) -> tuple[str, ...]:
        """The cluster's nodes, as the inventory names them now; InventoryError when it does not."""
        return read(self.inventory).nodes()

    def find(self, name: str) -> Guest | None:
        """The VM of that name, as the first node that answers lists the cluster's VMs; None when
        it lists none, Unnamed when that does not show that there is none."""
        try:
            nodes = self.nodes()
        except InventoryError as e:
            raise StepFailed(f"no PVE node to ask for {name}: {e}") from None
        failures = []
        for node in nodes:
            ran = self.ssh.run(node, RESOURCES, "")
            if ran.code != 0:
                failures.append(f"on {node} it {said(ran, self.ssh.bound)}")
                continue
            try:
                listed = json.loads(ran.output)
            except json.JSONDecodeError:
                raise StepFailed(f"pvesh on {node} printed no list of VMs", ran.output) from None
            vms = [r for r in listed if r.get("type") == "qemu" and not r.get("template")]
            found = [r for r in vms if r.get("name") == name]
            if not found:
                if offline := sorted({r["node"] for r in vms if "name" not in r}):
                    raise Unnamed(
                        f"the PVE cluster does not show whether {name} exists: it lists the VMs on "
                        f"{', '.join(offline)} without their names, as those of an offline node"
                    )
                return None
            if len(found) > 1:
                raise StepFailed(f"the PVE cluster has {len(found)} VMs named {name}, not one")
            (vm,) = found
            return Guest(name, vm["node"], int(vm["vmid"]), vm["status"], vm["uptime"])
        raise StepFailed(f"no PVE node lists the cluster's VMs: {'; '.join(failures)}")

    def live(self, guest: Guest) -> Guest:
        """The VM with its status and uptime as its node has them now. A node that does not answer,
        or that says neither running nor stopped, as of a paused VM, fails it. --verbose has the
        uptime, and as qmpstatus what the command prints as the status without it."""
        command = ("qm", "status", str(guest.vmid), "--verbose")
        output = self._call(guest, command)
        fields = dict(re.findall(r"^(\w+): (.*)$", output, re.MULTILINE))
        status = fields.get("qmpstatus", "nothing")
        if status not in (RUNNING, STOPPED):
            raise StepFailed(
                f"{' '.join(command)} on {guest.node} says {status}, neither running nor stopped",
                output,
            )
        return replace(guest, status=status, uptime=int(fields["uptime"]))

    def start(self, guest: Guest) -> None:
        self._call(guest, ("qm", "start", str(guest.vmid)))

    def shutdown(self, guest: Guest) -> None:
        """A clean shutdown, forced past SHUTDOWN_TIMEOUT; done once the VM is stopped."""
        timeout = ("--timeout", str(SHUTDOWN_TIMEOUT), "--forceStop", "1")
        self._call(guest, ("qm", "shutdown", str(guest.vmid), *timeout))

    def agent(self, guest: Guest) -> str | None:
        """Why the VM's guest agent does not answer a ping; None when it answers."""
        try:
            self._call(guest, ("qm", "guest", "cmd", str(guest.vmid), "ping"))
        except StepFailed as e:
            return f"its guest agent does not answer: {e.error}"
        return None

    def guest_exec(
        self,
        guest: Guest,
        command: Sequence[str],
        stdin: str,
        what: str,
        redact: Callable[[str], str],
    ) -> str:
        """What the command prints on its standard output, run in the VM as root by its guest agent.
        sudo logs the command line on the PVE node, so a secret goes in on stdin. what: the command
        in the words of its failures; redact: takes the secrets out of every text a failure has.
        Unreached where qm did not answer; any other failure is the command's own, with its standard
        error alone."""
        passing = ("--pass-stdin", "1") if stdin else ()
        remote = (
            *("sudo", "-n", "qm", "guest", "exec", str(guest.vmid)),
            *("--timeout", str(QM_BOUND), *passing, "--"),
            *("timeout", str(GUEST_BOUND), *command),
        )
        ran = self.ssh.run(guest.node, remote, stdin)
        if ran.code != 0:
            quiet = Ran(ran.code, redact(ran.output))
            raise Unreached(
                f"qm guest exec {guest.vmid} on {guest.node} {said(quiet, self.ssh.bound)}",
                quiet.output,
            )
        answer = _answer(ran.output)
        if answer is None:
            raise StepFailed(f"{what}: qm printed no answer of the guest agent", redact(ran.output))
        if not answer.get("exited"):
            raise StepFailed(f"{what} did not finish within {QM_BOUND} s")
        err = redact(answer.get("err-data") or "").strip()
        code = answer.get("exitcode")
        if code == TIMED_OUT:
            raise StepFailed(f"{what} did not finish within {GUEST_BOUND} s", err)
        if code != 0:
            last = f": {err.splitlines()[-1]}" if err else ""
            raise StepFailed(f"{what} exited {code}{last}", err)
        if answer.get("out-truncated"):
            raise StepFailed(f"{what} printed more than the guest agent passes on")
        return answer.get("out-data") or ""

    def _call(self, guest: Guest, command: tuple[str, ...]) -> str:
        ran = self.ssh.run(guest.node, ("sudo", "-n", *command), "")
        if ran.code != 0:
            raise StepFailed(
                f"{' '.join(command)} on {guest.node} {said(ran, self.ssh.bound)}", ran.output
            )
        return ran.output


class VmStart(Step):
    """Has the VM up for the plan's steps on it, where it runs staged for them (location_name), and
    waits until its guest agent and what each of those steps acts on answer (Step.unanswered),
    within BOOT_BOUND: past it, NoAnswer. Where the plan started the VM, in this run or abort or an
    earlier one, it waits until they have answered for STEADY without a break, counted anew after
    each failure. A VM that runs is left as it is, one an earlier plan left up the rotator's to shut
    down after this one; one that does not run is started, the start staged first (started_name), so
    whichever run of the plan ends it shuts the VM down again (executor); one the cluster does not
    list is nothing to do. A node that does not say whether the VM runs, or that refuses the start,
    fails it. It mutates nothing a rollback undoes: the shutdown is the executor's, whatever the
    plan's outcome."""

    type = "vm.start"
    estimate = 180 + STEADY  # a boot of microk8s and microceph
    logs_in = True

    def __init__(self, pve: Pve, guest: str, steps: Sequence[Step]):
        super().__init__(f"vm.start:{guest}", f"start {guest} if it is off")
        self.pve = pve
        self.guest = guest
        self.steps = tuple(steps)  # the plan's steps on the VM

    def run(self, ctx: Context) -> str:
        return self.up(ctx)

    def up(self, ctx: Context) -> str:
        """What it found and did, once the VM's guest agent and every step on the VM answer, for
        STEADY without a break where the plan started it."""
        found = self.pve.find(self.guest)
        if found is None:
            ctx.stage(location_name(self.guest), ABSENT)
            return f"{self.guest} does not exist: nothing to start"
        ctx.stage(location_name(self.guest), f"{found.node}/{found.vmid}")
        found = self.pve.live(found)
        if found.status == RUNNING:
            left = ctx.left_up.get(self.guest)
            if ctx.staged(started_name(self.guest)) is not None:
                whose = "the plan started it"
            elif left is not None and not found.started_since(left.since, ctx.now):
                whose = "left up by an earlier plan, it is shut down after this one"
            else:
                whose = "left running"
            done = f"{self.guest} runs on {found.node}: {whose}"
        else:
            ctx.progress(f"{self.guest} is {found.status} on {found.node}: starting it")
            ctx.stage(started_name(self.guest), found.node)
            self.pve.start(found)
            done = f"{self.guest} started on {found.node}: it is shut down again after the plan"
        with self.pve.ssh.once():
            wait(
                self.pve,
                ctx,
                BOOT_BOUND,
                BOOT_POLL,
                lambda: self.pve.agent(found) or self.unanswered_on(ctx.bao),
                f"{self.guest} did not answer",
                failed=NoAnswer,
                steady=STEADY if ctx.staged(started_name(self.guest)) is not None else 0,
            )
        return done

    def leave_out(self, ctx: Context) -> None:
        """Has the undo that comes next leave the VM alone, as one that does not exist."""
        ctx.stage(location_name(self.guest), ABSENT)

    def unanswered_on(self, bao: OpenBao) -> str | None:
        """Why a step on the VM does not answer; None when every one does."""
        return next((why for step in self.steps if (why := step.unanswered(bao))), None)


def starts(pve: Pve, steps: Sequence[Step]) -> list[Step]:
    """A vm.start of each VM a step names (Step.vms), in the order the steps first name them."""
    guests = dict.fromkeys(guest for step in steps for guest in step.vms)
    return [VmStart(pve, guest, [s for s in steps if guest in s.vms]) for guest in guests]


@dataclass(frozen=True)
class Shutdown:
    """How the shutdown of a VM the rotator started ended."""

    line: str  # what it did, or why the VM is still up
    left: LeftUp | None  # the VM's record as it stands in the run state now
    lost: bool = False  # it is still up, and that could not be recorded


def shut_down(
    pve: Pve,
    state: State,
    guest: str,
    standing: LeftUp | None,
    *,
    started: bool,
    follow: Callable[[], None],
    clock: Callable[[], datetime.datetime],
) -> Shutdown:
    """Shuts down a VM the rotator started, and has its record in the run state follow: gone once
    the VM is stopped or absent, or was started again by somebody else, who has it left running;
    kept, with why, while it is still up. Nothing that goes wrong is raised: a shutdown fails no
    rotation. standing: the record of it that stands; started: the plan that ends here started the
    VM itself, so nobody else did since; follow: has the login key follow its leaf."""
    tried = clock()
    try:
        follow()
        line = _down(pve, guest, None if started else standing, clock)
        left = None
    except Exception as e:
        why, _ = failure(e)
        line = f"{guest} is not shut down: {why}"
        left = LeftUp(tried if started else standing.since, why)
    if left != standing:
        try:
            state.leave_up(guest, left)
        except OpenBaoError as e:
            unrecorded = f"{line}. That is not recorded in the run state: {e}"
            return Shutdown(unrecorded, standing, lost=left is not None)
    return Shutdown(line, left)


def _down(pve: Pve, guest: str, left: LeftUp | None, clock: Callable[[], datetime.datetime]) -> str:
    found = pve.find(guest)
    if found is None:
        return f"{guest} does not exist"
    found = pve.live(found)
    if found.status == STOPPED:
        return f"{guest} is stopped already"
    if left is not None and found.started_since(left.since, clock()):
        return f"{guest} was started again by somebody else: left running"
    pve.shutdown(found)
    return f"{guest} shut down on {found.node}"
