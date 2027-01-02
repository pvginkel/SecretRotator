"""The PVE cluster's nodes as the rotator calls them over SSH (Ssh.run): `sudo -n pvesh get
/cluster/resources --type vm --output-format json`, `sudo -n qm status <id> --verbose`, `sudo -n qm
start <id>`, `sudo -n qm shutdown <id> --timeout 300 --forceStop 1`, `sudo -n qm guest cmd <id>
ping` and `sudo -n qm guest exec <id> --timeout 60 [--pass-stdin 1] -- <command…>`, played on the
VMs it holds. A VM's started and stopped hooks are what its start and its shutdown do to what runs
in it; its agent, the guest agent, answers a ping while the VM runs, and runs a command with its
stdin and answers (exit code, stdout, stderr), or None for a command that does not finish; the
default one is given no command. A VM whose agent is None has no guest agent running. The list is as
PVE 8.4.1 gives it: a VM's uptime in seconds, 0 unless it runs, and the VMs of a node offline for
some minutes without a name, a status or statistics (/usr/share/perl5/PVE/API2Tools.pm on pve1, read
2026-12-31). Given a clock, the list lags: it has a VM's status and uptime as the nodes last
reported them, every REPORTS seconds, while qm status on the VM's node has them as they are."""

import contextlib
import datetime
import json
from collections.abc import Callable
from dataclasses import dataclass, field

from secret_rotator.ansiblesteps import Ran
from secret_rotator.vmsteps import PVE_BOUND, RESOURCES

NOW = datetime.datetime(2026, 10, 5, 4, 30, tzinfo=datetime.UTC)  # plans.NOW
PVE_NODES = ("pve", "pve1", "pve2")  # as inventory.yml names them
REPORTS = 10  # $updatetime of /usr/share/perl5/PVE/Service/pvestatd.pm on pve, read 2026-12-31


def no_command(command, stdin):
    raise AssertionError(f"the test gave the guest agent no command to answer: {command}")


@dataclass
class FakeVm:
    name: str
    vmid: int
    node: str
    status: str = "stopped"  # or running, or paused, as qm status without --verbose prints it
    started: Callable[[], None] = lambda: None
    stopped: Callable[[], None] = lambda: None
    agent: Callable[[tuple[str, ...], str], tuple[int, str, str] | None] | None = no_command
    since: datetime.datetime = NOW - datetime.timedelta(days=30)  # when it was last started


@dataclass
class FakePve:
    vms: list[FakeVm]
    bound: int = PVE_BOUND
    calls: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)  # (node, remote)
    down: set[str] = field(default_factory=set)  # nodes ssh does not reach
    offline: set[str] = field(default_factory=set)  # nodes down for more than 5 minutes
    refused: set[str] = field(default_factory=set)  # qm commands that fail: "start", "shutdown"
    now: Callable[[], datetime.datetime] = lambda: NOW  # paces the uptimes
    clock: Callable[[], float] | None = None  # paces the nodes' reports; None: the list is live
    reported: dict[int, dict] = field(default_factory=dict)  # each VM's state, by its id
    reported_at: float | None = None  # by the clock
    stdins: list[str] = field(default_factory=list)  # each call's stdin, in order
    polled: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)  # calls within once()
    polling: bool = False

    @contextlib.contextmanager
    def once(self):
        self.polling = True
        try:
            yield
        finally:
            self.polling = False

    def run(self, host, remote, stdin):
        remote = tuple(remote)
        self.calls.append((host, remote))
        if self.polling:
            self.polled.append((host, remote))
        self.stdins.append(stdin)
        if host in self.down | self.offline:
            return Ran(255, f"ssh: connect to host {host} port 22: No route to host\n")
        if remote[:4] == ("sudo", "-n", "qm", "guest"):
            return self.guest(host, remote[4:], stdin)
        assert stdin == "", stdin
        if remote == RESOURCES:
            self.report()
            return Ran(0, json.dumps([self.listed(vm) for vm in self.vms]))
        sudo, qm, verb, vmid, *rest = remote[:2], *remote[2:]
        assert (sudo, qm) == (("sudo", "-n"), "qm"), remote
        (vm,) = [vm for vm in self.vms if str(vm.vmid) == vmid]
        if vm.node != host:
            return Ran(255, f"Configuration file 'nodes/{host}/qemu-server/{vmid}.conf' absent\n")
        if verb in self.refused:
            return Ran(255, f"{verb} failed: refused\n")
        if verb == "status":
            assert rest == ["--verbose"], remote
            fields = {"name": vm.name, "qmpstatus": vm.status, **self.state(vm), "vmid": vmid}
            return Ran(0, "".join(f"{name}: {value}\n" for name, value in fields.items()))
        if verb == "start":
            assert rest == [], remote
            if vm.status == "running":
                return Ran(255, f"VM {vmid} already running\n")
            vm.status = "running"
            vm.since = self.now()
            vm.started()
            return Ran(0, "")
        assert verb == "shutdown" and rest == ["--timeout", "300", "--forceStop", "1"], remote
        vm.status = "stopped"
        vm.stopped()
        return Ran(0, "")

    def state(self, vm):
        """Whether the VM has a process, as a paused one has, and for how long."""
        if vm.status == "stopped":
            return {"status": "stopped", "uptime": 0}
        up = (self.now() - vm.since).total_seconds()
        return {"status": "running", "uptime": int(up)}

    def report(self):
        """The nodes report their VMs' state to the list, where that is due."""
        at = self.clock() if self.clock else None
        if at is None or self.reported_at is None or at >= self.reported_at + REPORTS:
            self.reported = {vm.vmid: self.state(vm) for vm in self.vms}
            self.reported_at = at

    def listed(self, vm):
        entry = {"id": f"qemu/{vm.vmid}", "type": "qemu", "vmid": vm.vmid, "node": vm.node}
        if vm.node in self.offline:
            return entry | {"status": "unknown"}
        return entry | {"name": vm.name, "template": 0} | self.reported[vm.vmid]

    def guest(self, host, args, stdin):
        """qm's answer to a guest ping or a guest exec on a node: a ping's as qm on pve answered
        one, 2026-10-10."""
        verb, vmid = args[:2]
        (vm,) = [vm for vm in self.vms if str(vm.vmid) == vmid]
        if vm.node != host:
            return Ran(255, f"Configuration file 'nodes/{host}/qemu-server/{vmid}.conf' absent\n")
        if verb == "cmd":
            assert args[2:] == ("ping",) and stdin == "", args
            if vm.status != "running":
                return Ran(2, f"VM {vmid} is not running\n")
            if vm.agent is None:
                return Ran(255, "QEMU guest agent is not running\n")
            return Ran(0, "")
        return self.guest_exec(vm, args, stdin)

    def guest_exec(self, vm, args, stdin):
        """qm's answer, its result printed pretty after any warning, as `qm guest exec` prints it
        on the node the VM is on."""
        at = args.index("--")
        (exec_, vmid, *options), command = args[:at], args[at + 1 :]
        assert exec_ == "exec" and options[:2] == ["--timeout", "60"], args
        assert options[2:] == (["--pass-stdin", "1"] if stdin else []), args
        if vm.status != "running":
            return Ran(255, f"VM {vmid} not running\n")
        if vm.agent is None:
            return Ran(255, "QEMU guest agent is not running\n")
        answered = vm.agent(command, stdin)
        if answered is None:
            return Ran(0, 'timeout reached, returning pid\n{\n   "pid" : 4242\n}\n')
        code, out, err = answered
        result = {"exitcode": code, "exited": 1}
        result |= {"out-data": out} if out else {}
        result |= {"err-data": err} if err else {}
        return Ran(0, json.dumps(result, indent=3, sort_keys=True) + "\n")

    def pings(self):
        """(node, VM id) of every guest ping, in order."""
        return [(node, remote[5]) for node, remote in self.calls if remote[3:5] == ("guest", "cmd")]

    def commands(self):
        """(node, the qm verb) of every qm start and shutdown, in order."""
        return [
            (node, remote[3])
            for node, remote in self.calls
            if remote[2] == "qm" and remote[3] in ("start", "shutdown")
        ]
