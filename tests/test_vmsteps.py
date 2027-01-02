"""The VM that may be off (vmsteps, slice 061 ruling D3, Ansible slice 060 ruling D2): a plan with
a step on such VMs starts with a vm.start of each, which finds the VM's node through the PVE
cluster, stages where it runs for the steps on it, starts it there if the node says it is stopped,
its start staged first, and waits until its guest agent and every step on it answer, for STEADY
without a break where the plan started it, in a run and a rollback alike; a VM the cluster does not
list is absent, nothing to start; whether a VM runs and since when is asked of its node, never taken
from the cluster's list, which lags; the executor has each VM up for each step or undo on it, in a
run, a resume, a Retry or a rollback, and shuts it down when the run or abort ends, whatever its
outcome, if and only if the plan started it, also when an earlier process did; an unattended run
keeps it up for the rollback that follows a failure; a VM that does not answer skips an unattended
run and fails an attended one; PVE refusing the start, or a node that does not say whether the VM
runs, fails the plan before anything changes; a shutdown fails nothing; a dry run starts nothing. A
VM that could not be shut down has a record in the run state, whatever the outcome, by which the
next plan with a step on it shuts it down, unless it is down or somebody else has started it again;
a VM PVE lists without its name, as one on an offline node, is not absent; an undo that skips what
does not answer runs without a VM that does not come up, staged as absent. The PVE nodes are those
the Ansible inventory names at each lookup: a plan with a step on such a VM is refused when it names
none, and a lookup that finds that later fails as with no node answering."""

import dataclasses
import datetime

import pytest
from fake_pve import PVE_NODES, REPORTS, FakePve, FakeVm, no_command
from fixtures import compliant_store
from plans import (
    LEAF,
    NOW,
    Confirm,
    Journal,
    RandomLike,
    Recorder,
    Tool,
    client,
    fake,
    flight_of,
    left_up_of,
    lock,
    put_flight,
    put_left_up,
    run_state,
    state_of,
)

from secret_rotator.ansiblesteps import Ran
from secret_rotator.audit import audit
from secret_rotator.contract import STATE_LEAF
from secret_rotator.executor import Abandon, Executor, Outcome
from secret_rotator.model import Action, Finished, Progress, Skipped, StepFailed
from secret_rotator.openbao import OpenBaoError
from secret_rotator.plan import PlanError, StepFactory, build, target
from secret_rotator.sshsteps import Ssh
from secret_rotator.staging import NOT_LANDED, staging_leaf
from secret_rotator.state import LeafState, LeftUp
from secret_rotator.vmsteps import (
    ABSENT,
    DEV_VM,
    PVE_BOUND,
    RESOURCES,
    STEADY,
    Guest,
    Pve,
    Unreached,
    VmStart,
    location_name,
    started_name,
)

STAGING = staging_leaf("random", LEAF)
STATUS = ("sudo", "-n", "qm", "status", "919", "--verbose")
SHUTDOWN = ("--timeout", "300", "--forceStop", "1")
BOOT = 120  # seconds the fake VM takes to answer once started
SLOW = 15  # seconds a Slow step takes, in a run and in an undo
START = f"vm.start:{DEV_VM}"
RECORD = started_name(DEV_VM)
NO_ANSWER = f"{DEV_VM} did not answer within 15 min: the system does not answer"
NO_AGENT = (
    "its guest agent does not answer: qm guest cmd 919 ping on pve exited 255: "
    "QEMU guest agent is not running"
)
SCRATCH = "wrkscratchk8s1"
REFUSED = "qm shutdown 919 --timeout 300 --forceStop 1 on pve exited 255: shutdown failed: refused"
NOT_SHOWN = (
    f"the PVE cluster does not show whether {DEV_VM} exists: it lists the VMs on pve without their "
    f"names, as those of an offline node"
)
DAY = datetime.timedelta(days=1)


class Clock:
    """A fake clock whose sleep runs what falls due."""

    def __init__(self):
        self.now = 0.0
        self.events = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        due = [e for e in self.events if e[0] <= self.now]
        self.events = [e for e in self.events if e[0] > self.now]
        for _, event in due:
            event()

    def later(self, lag, event):
        self.events.append((self.now + lag, event))


class OnVm(Tool):
    """A Tool step on the VM, whose run and undo need what runs in it to answer."""

    vms = (DEV_VM,)

    def __init__(self, id, journal, world, **kwargs):
        super().__init__(id, journal, **kwargs)
        self.world = world

    def unanswered(self, bao):
        return None if self.world.answering else "the system does not answer"

    def run(self, ctx):
        assert self.world.answering, f"{self.id} ran with the VM down"
        return super().run(ctx)

    def undo(self, ctx):
        assert self.world.answering, f"{self.id} undone with the VM down"
        return super().undo(ctx)


class Slow(OnVm):
    """An OnVm step whose run and undo each take SLOW seconds."""

    def run(self, ctx):
        detail = super().run(ctx)
        self.world.clock.sleep(SLOW)
        return detail

    def undo(self, ctx):
        detail = super().undo(ctx)
        self.world.clock.sleep(SLOW)
        return detail


class Where(Tool):
    """A Tool step on the VMs that records, at each run and undo, where each runs as staged then
    and the status of every VM of the fake PVE cluster."""

    def __init__(self, id, world, guests=(DEV_VM,), **kwargs):
        super().__init__(id, world.journal, **kwargs)
        self.vms = tuple(guests)
        self.world = world
        self.seen = []

    def look(self, action, ctx):
        where = tuple(ctx.staged(location_name(guest)) for guest in self.vms)
        self.seen.append((action, where, tuple(vm.status for vm in self.world.fake.vms)))

    def run(self, ctx):
        self.look("run", ctx)
        return super().run(ctx)

    def undo(self, ctx):
        self.look("undo", ctx)
        return super().undo(ctx)


class World:
    """The compliant store on the fake OpenBao and srvk8sdev on a node of the fake PVE cluster,
    stopped unless running; what runs in it answers BOOT seconds after a start, unless boots is
    False, and stops answering at a shutdown; after a start it goes away again for each of
    restarts, (seconds after the first answer, seconds it is away); its guest agent answers
    agent_lag seconds after a start, never when None. The cluster's list lags. Its starts see the
    staging leaf's record."""

    def __init__(self, *, running=False, node="pve", boots=True, agent_lag=0, restarts=()):
        self.clock = Clock()
        self.bao = fake()
        self.answering = running
        self.boots = boots
        self.agent_lag = agent_lag
        self.restarts = restarts
        self.records = []  # the staging leaf's record of the start, as each start found it
        self.vm = FakeVm(
            DEV_VM,
            919,
            node,
            "running" if running else "stopped",
            started=self.started,
            stopped=self.halted,
            agent=no_command if agent_lag == 0 else None,
        )
        self.now = NOW  # the date the rotator and the VMs' uptimes go by
        self.fake = FakePve([self.vm], now=lambda: self.now, clock=self.clock.clock)
        self.pve = Pve(self.fake, sleep=self.clock.sleep, clock=self.clock.clock)
        self.journal = Journal()

    def started(self):
        staged = self.bao.leaves.get(STAGING, {}).get("data", {})
        self.records.append(staged.get(RECORD))
        if self.boots:
            self.clock.later(BOOT, self.answers)
            for after, away in self.restarts:
                self.clock.later(BOOT + after, self.away)
                self.clock.later(BOOT + after + away, self.answers)
        if self.agent_lag:
            self.clock.later(self.agent_lag, lambda: setattr(self.vm, "agent", no_command))

    def answers(self):
        self.answering = True

    def away(self):
        self.answering = False

    def halted(self):
        """Shut down: what its boot still had to come does not."""
        self.away()
        self.clock.events.clear()

    def on(self, id, **kwargs):
        return OnVm(id, self.journal, self, **kwargs)

    def plan(self, *extra):
        leaf = target(LEAF, "random", ["token"], audit(compliant_store()))
        return build(RandomLike(*extra), leaf, pve=self.pve)

    def executor(self, plan, *answers, dry_run=False, ansible_key=None):
        self.recorder = Recorder(*answers)
        return Executor(
            client(self.bao),
            plan,
            self.recorder,
            lock(self.bao),
            state=run_state(self.bao),
            dry_run=dry_run,
            clock=lambda: self.now,
            ansible_key=ansible_key,
        )

    def commands(self):
        return self.fake.commands()


class TestThePlan:
    def test_a_plan_with_steps_on_a_vm_starts_with_one_vm_start_that_waits_on_them(self):
        world = World()
        a, b = world.on("a"), world.on("b")
        plan = world.plan(a, Tool("between", world.journal), b)
        assert [s.id for s in plan.steps] == [
            START,
            "random.generate:token",
            "kv.write",
            "kv.copy:iac/copy#token",
            "a",
            "between",
            "b",
            "kv.stamp",
        ]
        start = plan.steps[0]
        assert isinstance(start, VmStart) and start.steps == (a, b)
        assert (start.title, start.mutates, start.vms, start.undo) == (
            f"start {DEV_VM} if it is off",
            False,
            (),
            None,
        )
        no_vm = world.plan(Tool("t", world.journal))
        assert [s.id for s in no_vm.steps if s.type == "vm.start"] == []

    def test_each_vm_gets_a_start_in_the_order_the_steps_first_name_them(self):
        world = World()
        other = world.on("other")
        other.vms = ("wrkscratchk8s1",)
        plan = world.plan(other, world.on("dev"))
        assert [s.id for s in plan.steps[:2]] == ["vm.start:wrkscratchk8s1", START]

    def test_the_pve_cluster_is_reached_as_ansible_on_its_nodes_with_room_for_a_shutdown(self):
        pve = Pve()
        assert pve.nodes() == PVE_NODES == ("pve", "pve1", "pve2")
        assert pve.ssh.bound == PVE_BOUND > 300
        argv = pve.ssh.argv("pve", RESOURCES)
        assert argv[-12:] == ["-l", "ansible", "pve", *RESOURCES]
        assert isinstance(StepFactory(None).pve, Pve)


GONE = "the Ansible inventory {} cannot be read: No such file or directory"


class TestTheInventorysNodes:
    def asked(self, world):
        """The nodes a lookup of the VM asks for the list while none of them answers."""
        world.fake.down = {"pve", "pve1", "pve2", "pve3"}
        before = len(world.fake.calls)
        with pytest.raises(StepFailed, match="^no PVE node lists the cluster's VMs: "):
            world.pve.find(DEV_VM)
        return [node for node, _ in world.fake.calls[before:]]

    def test_a_node_added_or_taken_out_is_so_in_the_next_lookup(self, tmp_path):
        world = World()
        hosts = tmp_path / "hosts.yml"
        world.pve.inventory = hosts
        hosts.write_text("all: {children: {proxmox: {hosts: {pve: , pve1: }}}}\n")
        assert self.asked(world) == ["pve", "pve1"]
        hosts.write_text("all: {children: {proxmox: {hosts: {pve1: , pve3: }}}}\n")
        assert self.asked(world) == ["pve1", "pve3"]

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            (None, "cannot be read: No such file or directory"),
            ("all: {children: {k8s: }}\n", "has no group proxmox"),
            ("all: {children: {proxmox: }}\n", "has no host in proxmox"),
        ],
    )
    def test_a_plan_with_a_step_on_a_vm_is_refused_without_them_and_one_with_none_is_not(
        self, tmp_path, text, why
    ):
        world = World()
        world.pve.inventory = tmp_path / "hosts.yml"
        if text is not None:
            world.pve.inventory.write_text(text)
        with pytest.raises(PlanError) as e:
            world.plan(world.on("a"))
        assert str(e.value) == f"{LEAF}: the Ansible inventory {world.pve.inventory} {why}"
        assert world.executor(world.plan(Tool("t", world.journal))).run() is Outcome.DONE
        assert world.fake.calls == []

    def test_a_start_that_meets_it_fails_before_anything_changes(self, tmp_path):
        world = World()
        plan = world.plan(world.on("a"))
        world.pve.inventory = tmp_path / "hosts.yml"
        executor = world.executor(plan)
        assert executor.run() is Outcome.FAILED
        assert world.recorder.failures()[0].error == (
            f"no PVE node to ask for {DEV_VM}: {GONE.format(world.pve.inventory)}"
        )
        assert world.journal == [] and world.fake.calls == []
        assert executor.abort() is Outcome.CANCELLED

    @pytest.mark.parametrize("meets", ["no inventory", "no node"])
    def test_a_rollback_that_meets_it_stops_there_and_goes_on_once_it_is_back(
        self, tmp_path, meets
    ):
        world = World()
        plan = world.plan(world.on("a"), Tool("b", world.journal, fail=1))
        executor = world.executor(plan)
        assert executor.run() is Outcome.FAILED and world.vm.status == "stopped"
        if meets == "no inventory":
            world.pve.inventory = tmp_path / "hosts.yml"
        else:
            world.fake.down = set(PVE_NODES)
        assert executor.abort() is Outcome.ROLLBACK_FAILED
        assert executor.failure.step.id == "a"
        assert executor.failure.error.startswith("no PVE node ")
        assert ("undo", "a") not in world.journal and flight_of(world.bao, LEAF) is not None
        world.pve.inventory = None
        world.fake.down = set()
        assert executor.run() is Outcome.ROLLED_BACK
        assert ("undo", "a") in world.journal and world.vm.status == "stopped"


class TestARun:
    def test_a_stopped_vm_is_started_on_its_node_for_the_plan_and_shut_down_after_it(self):
        world = World(node="pve1")
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        assert [call for call in world.fake.calls if call[1][3:5] != ("guest", "cmd")] == [
            ("pve", RESOURCES),
            ("pve1", STATUS),
            ("pve1", ("sudo", "-n", "qm", "start", "919")),
            ("pve", RESOURCES),
            ("pve1", STATUS),
            ("pve1", ("sudo", "-n", "qm", "shutdown", "919", *SHUTDOWN)),
        ]
        assert set(world.fake.pings()) == {("pve1", "919")}
        assert world.records == ["pve1"]
        assert world.vm.status == "stopped" and world.journal == [("run", "a")]
        assert world.clock.now >= BOOT
        assert executor.settled == [f"{DEV_VM} shut down on pve1"]
        start = [e for e in world.recorder.events if e.step.id == START]
        assert start[-1].detail == f"{DEV_VM} started on pve1: it is shut down again after the plan"
        assert Progress(start[0].step, Action.RUN, f"{DEV_VM} is stopped on pve1: starting it") in (
            start
        )
        assert flight_of(world.bao, LEAF) is None and state_of(world.bao, LEAF).status == "ok"

    def test_its_wait_makes_each_login_once_and_nothing_else_does(self):
        world = World()
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        pings = [call for call in world.fake.calls if call[1][3:5] == ("guest", "cmd")]
        assert pings and world.fake.polled == pings

    def test_a_running_vm_is_left_running(self):
        world = World(running=True)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        assert world.commands() == [] and world.vm.status == "running"
        assert executor.settled == []
        (finished,) = [
            e for e in world.recorder.events if e.step.id == START and isinstance(e, Finished)
        ]
        assert finished.detail == f"{DEV_VM} runs on pve: left running"

    def test_a_dry_run_starts_nothing(self):
        world = World()
        executor = world.executor(world.plan(world.on("a")), dry_run=True)
        assert executor.run() is Outcome.DRY_RUN
        assert world.fake.calls == [] and world.journal == []

    def test_a_node_that_does_not_answer_is_passed_over_and_none_answering_fails_the_start(self):
        world = World(node="pve1")
        world.fake.down = {"pve"}
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        assert [node for node, remote in world.fake.calls if remote == RESOURCES] == [
            "pve",
            "pve1",
            "pve",
            "pve1",
        ]
        world = World()
        world.fake.down = set(PVE_NODES)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.FAILED
        unreachable = "it exited 255: ssh: connect to host {} port 22: No route to host"
        assert world.recorder.failures()[0].error == "no PVE node lists the cluster's VMs: " + (
            "; ".join(f"on {n} {unreachable.format(n)}" for n in PVE_NODES)
        )
        assert world.journal == []


class TestAListThatLags:
    def listed(self, world):
        """The VM's status in the cluster's list."""
        return world.pve.find(DEV_VM).status

    def test_a_plan_right_after_one_that_shut_the_vm_down_starts_it_again(self):
        world = World()
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        assert (world.vm.status, self.listed(world)) == ("stopped", "running")
        executor = world.executor(world.plan(world.on("b")))
        assert executor.run(unattended=True) is Outcome.DONE
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")] * 2
        assert world.journal == [("run", "a"), ("run", "b")]
        assert executor.settled == [f"{DEV_VM} shut down on pve"]

    @pytest.mark.parametrize(
        ("choice", "outcome"),
        [(Abandon.ABORT, Outcome.CANCELLED), (Abandon.EXIT, Outcome.EXITED)],
    )
    def test_an_abort_or_exit_seconds_after_the_start_shuts_the_vm_down(self, choice, outcome):
        world = World()
        executor = world.executor(world.plan(world.on("a")))
        started, listed = world.vm.started, []

        def stopped_right_after():
            started()
            listed.append(self.listed(world))
            executor.stop(choice)

        world.vm.started = stopped_right_after
        assert executor.run() is outcome and listed == ["stopped"]
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert world.vm.status == "stopped" and left_up_of(world.bao) == {}
        assert executor.settled == [f"{DEV_VM} shut down on pve"]


DOWN = "exited 255: ssh: connect to host pve1 port 22: No route to host"


class TestANodeThatDoesNotSayWhetherTheVmRuns:
    """The list still has the VM, on pve1."""

    def silence(self, world, how):
        if how == "node down":
            world.fake.down = {"pve1"}
        else:
            world.vm.status = "paused"

    WHY = pytest.mark.parametrize(
        ("how", "why"),
        [("node down", DOWN), ("paused", "says paused, neither running nor stopped")],
    )

    @WHY
    @pytest.mark.parametrize("running", [False, True])
    def test_the_start_fails_and_nothing_is_started(self, how, why, running):
        world = World(running=running, node="pve1")
        self.silence(world, how)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run(unattended=True) is Outcome.FAILED
        (failed,) = world.recorder.failures()
        assert failed.step.id == START
        assert failed.error == f"qm status 919 --verbose on pve1 {why}"
        assert world.commands() == [] and world.journal == []

    @WHY
    def test_the_shutdown_leaves_the_vm_up_and_its_record_standing(self, how, why):
        world = World(node="pve1")
        plan = world.plan(world.on("a"), Confirm("c"))
        executor = world.executor(plan, Abandon.EXIT)
        ask = world.recorder.ask

        def silenced(step, request):
            self.silence(world, how)
            return ask(step, request)

        world.recorder.ask = silenced
        assert executor.run() is Outcome.EXITED
        said = f"qm status 919 --verbose on pve1 {why}"
        assert executor.settled == [f"{DEV_VM} is not shut down: {said}"]
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW, said)}
        assert world.commands() == [("pve1", "start")]

    def test_a_node_that_prints_no_status_fails_it(self):
        world = World(running=True)
        run = world.fake.run
        world.fake.run = lambda *args: Ran(0, "\n") if args[1] == STATUS else run(*args)
        with pytest.raises(StepFailed, match=r"on pve says nothing, neither running nor stopped$"):
            world.pve.live(world.pve.find(DEV_VM))


class TestWhateverTheOutcome:
    def test_a_failed_run_shuts_the_vm_down_and_a_retry_starts_it_again(self):
        world = World()
        executor = world.executor(world.plan(world.on("a", fail=1)))
        assert executor.run() is Outcome.FAILED
        assert world.vm.status == "stopped"
        assert executor.settled == [f"{DEV_VM} shut down on pve"]
        assert executor.run() is Outcome.DONE
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")] * 2
        assert world.journal == [("run", "a")] * 2

    def test_an_abort_has_the_vm_up_for_the_undos_on_it_and_shuts_it_down_after(self):
        world = World()
        executor = world.executor(world.plan(world.on("a"), Tool("b", world.journal, fail=1)))
        assert executor.run() is Outcome.FAILED
        assert world.vm.status == "stopped"
        assert executor.abort() is Outcome.ROLLED_BACK
        assert ("undo", "a") in world.journal and world.vm.status == "stopped"
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")] * 2
        assert executor.settled == [f"{DEV_VM} shut down on pve"]
        assert flight_of(world.bao, LEAF) is None

    def test_unattended_a_failure_keeps_the_vm_up_for_the_rollback_that_follows(self):
        world = World()
        executor = world.executor(world.plan(world.on("a"), Tool("b", world.journal, fail=1)))
        assert executor.run(unattended=True) is Outcome.FAILED
        assert world.vm.status == "running" and executor.settled == []
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert executor.settled == [f"{DEV_VM} shut down on pve"]

    def test_unattended_a_failure_abort_cannot_roll_back_shuts_the_vm_down(self):
        world = World()
        plan = world.plan(world.on("a", undoable=False), Tool("b", world.journal, fail=1))
        executor = world.executor(plan)
        assert executor.run(unattended=True) is Outcome.FAILED
        assert executor.abort_blocker() == "a cannot be taken back"
        assert world.vm.status == "stopped"
        assert executor.settled == [f"{DEV_VM} shut down on pve"]

    def test_a_plan_left_in_flight_at_an_operator_step_shuts_the_vm_down(self):
        world = World()
        executor = world.executor(world.plan(world.on("a"), Confirm("c")), Abandon.EXIT)
        assert executor.run() is Outcome.EXITED
        assert world.vm.status == "stopped"
        assert flight_of(world.bao, LEAF).step == "c"
        assert RECORD not in world.bao.data(STAGING)

    def test_a_resume_shuts_down_the_vm_an_earlier_process_started_and_leaves_another_s(self):
        world = World(running=True)
        plan = world.plan(world.on("a"))
        put_flight(world.bao, "random", LEAF, ["token"], "a", **{RECORD: "pve"})
        assert world.executor(plan).run() is Outcome.DONE
        assert world.commands() == [("pve", "shutdown")]
        world = World(running=True)
        plan = world.plan(world.on("a"))
        put_flight(world.bao, "random", LEAF, ["token"], "a")
        assert world.executor(plan).run() is Outcome.DONE
        assert world.commands() == [] and world.vm.status == "running"

    def test_a_resume_past_the_start_starts_the_stopped_vm_before_the_step_on_it(self):
        world = World()
        plan = world.plan(world.on("a"))
        put_flight(world.bao, "random", LEAF, ["token"], "a")
        executor = world.executor(plan)
        assert executor.run() is Outcome.DONE
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert world.recorder.lines()[:2] == [("started", "a", Action.RUN), ("ok", "a", Action.RUN)]

    def test_a_resume_whose_vm_pve_will_not_start_keeps_the_step_not_landed(self):
        world = World()
        world.fake.refused = {"start"}
        plan = world.plan(world.on("a"))
        put_flight(world.bao, "random", LEAF, ["token"], "a", **{NOT_LANDED: "a"})
        executor = world.executor(plan)
        assert executor.run() is Outcome.FAILED
        (failed,) = world.recorder.failures()
        assert (failed.step.id, failed.error) == (
            "a",
            "qm start 919 on pve exited 255: start failed: refused",
        )
        assert world.journal == []
        assert world.bao.data(STAGING).get(NOT_LANDED) == "a"
        assert ("a", Action.UNDO) not in [(s.id, action) for s, action in executor.rollback()]

    def test_a_shutdown_that_fails_fails_no_rotation(self):
        world = World()
        world.fake.refused = {"shutdown"}
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        assert executor.settled == [f"{DEV_VM} is not shut down: {REFUSED}"]
        assert state_of(world.bao, LEAF).stamps == {"token": "2026-10-05"}
        assert flight_of(world.bao, LEAF) is None


class TestAVmThatDoesNotComeUp:
    def test_unattended_the_plan_is_skipped_nothing_of_it_left_and_the_vm_shut_down(self):
        world = World(boots=False)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run(unattended=True) is Outcome.SKIPPED
        assert executor.skip == Skipped(executor.plan.steps[0], NO_ANSWER)
        assert world.recorder.events[-1] == executor.skip
        assert world.recorder.failures() == [] and world.journal == []
        assert world.vm.status == "stopped" and world.commands()[-1] == ("pve", "shutdown")
        assert world.clock.now >= 900
        assert flight_of(world.bao, LEAF) is None
        assert state_of(world.bao, LEAF) == LeafState()
        assert lock(world.bao).holder() is None

    def test_unattended_a_running_vm_whose_steps_do_not_answer_skips_the_plan_and_stays_up(self):
        world = World(running=True)
        world.answering = False
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run(unattended=True) is Outcome.SKIPPED
        assert executor.skip == Skipped(executor.plan.steps[0], NO_ANSWER)
        assert world.recorder.failures() == [] and world.journal == []
        assert world.commands() == [] and world.vm.status == "running"
        assert world.clock.now >= 900
        assert flight_of(world.bao, LEAF) is None

    def test_attended_it_fails_the_plan_and_the_vm_is_shut_down(self):
        world = World(boots=False)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.FAILED
        assert world.recorder.failures()[0].error == NO_ANSWER
        assert world.vm.status == "stopped"
        assert executor.abort() is Outcome.CANCELLED

    def test_unattended_one_after_a_mutating_step_fails_the_plan(self):
        world = World(boots=False)
        plan = world.plan(world.on("a"))
        start, *rest = plan.steps
        after_write = [s.id for s in rest].index("kv.write") + 1
        steps = (*rest[:after_write], start, *rest[after_write:])
        executor = world.executor(dataclasses.replace(plan, steps=steps))
        assert executor.run(unattended=True) is Outcome.FAILED
        assert world.recorder.failures()[0].error == NO_ANSWER
        assert world.vm.status == "running"
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.vm.status == "stopped"

    def test_a_start_pve_refuses_fails_the_plan_before_anything_changes(self):
        world = World()
        world.fake.refused = {"start"}
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run(unattended=True) is Outcome.FAILED
        (failed,) = world.recorder.failures()
        assert (failed.step.id, failed.error) == (
            START,
            "qm start 919 on pve exited 255: start failed: refused",
        )
        assert world.journal == [] and world.vm.status == "stopped"
        assert executor.abort() is Outcome.CANCELLED
        assert executor.settled == [f"{DEV_VM} is stopped already"]
        assert flight_of(world.bao, LEAF) is None


def test_a_vm_found_running_that_the_plan_started_is_the_plan_s_to_shut_down():
    world = World(running=True)
    put_flight(world.bao, "random", LEAF, ["token"], START, **{RECORD: "pve"})
    assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
    (finished,) = [
        e for e in world.recorder.events if e.step.id == START and isinstance(e, Finished)
    ]
    assert finished.detail == f"{DEV_VM} runs on pve: the plan started it"
    assert world.commands() == [("pve", "shutdown")]


def test_no_test_reaches_the_real_ssh(tmp_path):
    known_hosts = tmp_path / "homelab"
    known_hosts.write_text("@cert-authority * ssh-ed25519 AAAA\n")
    with pytest.raises(AssertionError, match="^a test ran the real ssh: ssh -F none "):
        Pve(Ssh(known_hosts)).find(DEV_VM)


class TestTheSecondRestart:
    """MicroK8s's apiserver answers after a boot, goes away once more and comes back: a VM the plan
    started is up once it has answered for STEADY without a break."""

    # It goes away in the slow step's run or undo, after the first answer.
    RESTART = (SLOW - 1, 20)
    STEADILY = f"it answers, waiting until it has for {STEADY} s without a break"

    def slow(self, world):
        return Slow("slow", world.journal, world)

    def starts(self, world):
        return [e.detail for e in world.recorder.events if isinstance(e, Progress)]

    @pytest.mark.parametrize("unattended", [False, True])
    def test_a_run_outlasts_it(self, unattended):
        world = World(restarts=[self.RESTART])
        executor = world.executor(world.plan(self.slow(world), world.on("a")))
        assert executor.run(unattended=unattended) is Outcome.DONE
        assert world.journal == [("run", "slow"), ("run", "a")]
        assert self.STEADILY in self.starts(world)

    def test_a_rollback_that_starts_the_vm_again_outlasts_it(self):
        world = World(restarts=[self.RESTART])
        plan = world.plan(world.on("a"), self.slow(world), Tool("b", world.journal, fail=1))
        executor = world.executor(plan)
        assert executor.run() is Outcome.FAILED and world.vm.status == "stopped"
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.journal[-3:] == [("undo", "b"), ("undo", "slow"), ("undo", "a")]
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")] * 2

    def test_a_rollback_on_the_vm_the_run_kept_up_outlasts_one_too(self):
        world = World()
        plan = world.plan(world.on("a"), self.slow(world), Tool("b", world.journal, fail=1))
        executor = world.executor(plan)
        assert executor.run(unattended=True) is Outcome.FAILED and world.vm.status == "running"
        after, away = self.RESTART
        world.clock.later(after, world.away)
        world.clock.later(after + away, world.answers)
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")]

    def test_a_resume_of_a_start_cut_off_while_it_waited_outlasts_it(self):
        world = World(running=True)
        after, away = self.RESTART
        world.clock.later(after, world.away)
        world.clock.later(after + away, world.answers)
        put_flight(world.bao, "random", LEAF, ["token"], START, **{RECORD: "pve"})
        plan = world.plan(self.slow(world), world.on("a"))
        assert world.executor(plan).run() is Outcome.DONE
        assert world.journal == [("run", "slow"), ("run", "a")]

    def test_the_time_counts_anew_after_each_failure(self):
        # Polled every 10 s: it answers at BOOT, is away at 40, and again at 90.
        world = World(restarts=[(35, 10), (85, 10)])
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        assert world.clock.now == BOOT + 100 + STEADY
        told = self.starts(world)
        away = "the system does not answer"
        assert told[told.index(self.STEADILY) :] == [
            *[self.STEADILY] * 4,
            away,
            *[self.STEADILY] * 4,
            away,
            *[self.STEADILY] * 6,
        ]

    @pytest.mark.parametrize("running", [False, True])
    def test_a_vm_somebody_else_has_running_gets_no_extra_wait(self, running):
        """It is waited for until the first answer, in a run and in the rollback after it."""
        world = World(running=True)
        world.answering = running
        if not running:
            world.clock.later(40, world.answers)
        executor = world.executor(world.plan(world.on("a"), Tool("b", world.journal, fail=1)))
        assert executor.run() is Outcome.FAILED
        assert world.clock.now == (0 if running else 40)
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.clock.now == (0 if running else 40)
        assert self.STEADILY not in self.starts(world) and world.commands() == []

    def test_the_bound_holds_for_the_whole_wait_and_names_the_last_failure(self):
        world = World(boots=False)
        world.clock.later(900 - STEADY, world.answers)
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        assert world.journal == [("run", "a")]
        world = World(boots=False)
        world.clock.later(900 - STEADY + 10, world.answers)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run(unattended=True) is Outcome.SKIPPED
        assert executor.skip.reason == NO_ANSWER
        assert self.starts(world)[-1] == self.STEADILY
        assert world.clock.now == 900 and world.journal == []


class TestTheGuestAgent:
    def test_the_start_waits_until_the_vm_s_guest_agent_answers(self):
        world = World(agent_lag=BOOT + 80)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        start = executor.plan.steps[0]
        assert Progress(start, Action.RUN, NO_AGENT) in world.recorder.events
        assert world.clock.now >= BOOT + 80
        assert world.journal == [("run", "a")]

    def test_a_running_vm_s_agent_is_pinged_once_when_it_answers(self):
        world = World(running=True)
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        assert world.fake.pings() == [("pve", "919")]

    def test_unattended_a_started_vm_whose_agent_never_answers_skips_the_plan_and_is_shut_down(
        self,
    ):
        world = World(agent_lag=None)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run(unattended=True) is Outcome.SKIPPED
        assert executor.skip.reason == f"{DEV_VM} did not answer within 15 min: {NO_AGENT}"
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert world.vm.status == "stopped" and world.journal == []
        assert world.recorder.failures() == []
        assert flight_of(world.bao, LEAF) is None and state_of(world.bao, LEAF) == LeafState()


class TestACommandInAVm:
    """Pve.guest_exec."""

    GUEST = Guest(DEV_VM, "pve", 919, "running", 60)

    def played(self, code, output):
        """A client whose node answers so, and the calls it gets."""
        calls = []

        class Node:
            bound = PVE_BOUND

            def run(self, host, remote, stdin):
                calls.append((host, remote, stdin))
                return Ran(code, output)

        return Pve(Node()), calls

    def exec(self, pve, stdin="SECRET\n"):
        return pve.guest_exec(
            self.GUEST, ("cat", "-"), stdin, "cat in it", lambda text: text.replace("SECRET", "***")
        )

    @pytest.mark.parametrize("stdin", ["SECRET\n", ""])
    def test_it_runs_on_the_vm_s_node_bounded_a_secret_on_its_stdin_alone(self, stdin):
        answer = (
            'a warning of qm\n{\n   "exitcode" : 0,\n   "exited" : 1,\n   "out-data" : "o"\n}\n'
        )
        pve, calls = self.played(0, answer)
        assert self.exec(pve, stdin) == "o"
        ((host, remote, given),) = calls
        assert (host, given) == ("pve", stdin)
        assert " ".join(remote) == (
            f"sudo -n qm guest exec 919 --timeout 60{' --pass-stdin 1' if stdin else ''} -- "
            f"timeout 50 cat -"
        )

    @pytest.mark.parametrize(
        ("code", "output", "failed", "error", "technical"),
        [
            (
                255,
                "SECRET\nVM 919 not running: SECRET",
                Unreached,
                "qm guest exec 919 on pve exited 255: VM 919 not running: ***",
                "***\nVM 919 not running: ***",
            ),
            (
                None,
                "",
                Unreached,
                "qm guest exec 919 on pve did not finish within 360 s",
                "",
            ),
            (
                0,
                "SECRET, no JSON",
                StepFailed,
                "cat in it: qm printed no answer of the guest agent",
                "***, no JSON",
            ),
            (0, '{"pid": 4242}', StepFailed, "cat in it did not finish within 60 s", ""),
            (
                0,
                '{"exited": 1, "exitcode": 124}',
                StepFailed,
                "cat in it did not finish within 50 s",
                "",
            ),
            (
                0,
                '{"exited": 1, "exitcode": 1, "out-data": "SECRET", "err-data": "x\\nno SECRET"}',
                StepFailed,
                "cat in it exited 1: no ***",
                "x\nno ***",
            ),
            (
                0,
                '{"exited": 1, "exitcode": 0, "out-data": "SECRET", "out-truncated": 1}',
                StepFailed,
                "cat in it printed more than the guest agent passes on",
                "",
            ),
        ],
    )
    def test_a_failure_says_whose_it_is_with_the_secrets_taken_out(
        self, code, output, failed, error, technical
    ):
        pve, _ = self.played(code, output)
        with pytest.raises(StepFailed) as e:
            self.exec(pve)
        assert (type(e.value), e.value.error, e.value.technical) == (failed, error, technical)


class TestWhereTheVmRuns:
    @pytest.mark.parametrize("running", [False, True])
    def test_the_start_stages_its_node_and_id_for_the_steps_on_it(self, running):
        world = World(running=running, node="pve2")
        where = Where("w", world)
        assert world.executor(world.plan(where)).run() is Outcome.DONE
        assert where.seen == [("run", ("pve2/919",), ("running",))]
        assert world.vm.status == ("running" if running else "stopped")

    def test_a_vm_the_cluster_does_not_list_is_absent_and_nothing_is_started(self):
        world = World()
        world.fake.vms = []
        where = Where("w", world)
        executor = world.executor(world.plan(where))
        assert executor.run(unattended=True) is Outcome.DONE
        assert where.seen == [("run", (ABSENT,), ())]
        assert world.fake.calls == [("pve", RESOURCES)]
        (finished,) = [
            e for e in world.recorder.events if e.step.id == START and isinstance(e, Finished)
        ]
        assert finished.detail == f"{DEV_VM} does not exist: nothing to start"
        assert executor.settled == []

    def test_one_the_plan_started_that_is_gone_at_the_end_is_not_shut_down(self):
        world = World()
        put_flight(world.bao, "random", LEAF, ["token"], "kv.stamp", **{RECORD: "pve"})
        world.fake.vms = []
        executor = world.executor(world.plan(Where("w", world)))
        assert executor.run() is Outcome.DONE
        assert executor.settled == [f"{DEV_VM} does not exist"]
        assert world.commands() == []

    def test_two_vms_the_cluster_lists_by_one_name_fail_the_start(self):
        world = World()
        world.fake.vms.append(FakeVm(DEV_VM, 990, "pve1"))
        executor = world.executor(world.plan(Where("w", world)))
        assert executor.run(unattended=True) is Outcome.FAILED
        assert world.recorder.failures()[0].error == (
            f"the PVE cluster has 2 VMs named {DEV_VM}, not one"
        )
        assert world.commands() == [] and world.journal == []

    def test_a_resume_stages_where_the_vm_runs_now(self):
        world = World(running=True, node="pve1")
        where = Where("w", world)
        location = {location_name(DEV_VM): "pve/919"}
        put_flight(world.bao, "random", LEAF, ["token"], "w", **location)
        assert world.executor(world.plan(where)).run() is Outcome.DONE
        assert where.seen == [("run", ("pve1/919",), ("running",))]


class TestAStepOnTwoVms:
    def test_both_are_up_for_its_run_and_its_undo_and_shut_down_after_each(self):
        world = World()
        world.fake.vms.append(FakeVm(SCRATCH, 990, "pve1"))
        where = Where("w", world, (DEV_VM, SCRATCH))
        plan = world.plan(where, Tool("b", world.journal, fail=1))
        assert [s.id for s in plan.steps[:2]] == [START, f"vm.start:{SCRATCH}"]
        assert [s.steps for s in plan.steps[:2]] == [(where,), (where,)]
        executor = world.executor(plan)
        assert executor.run() is Outcome.FAILED
        assert executor.settled == [f"{DEV_VM} shut down on pve", f"{SCRATCH} shut down on pve1"]
        assert executor.abort() is Outcome.ROLLED_BACK
        up = ("pve/919", "pve1/990")
        assert where.seen == [("run", up, ("running",) * 2), ("undo", up, ("running",) * 2)]
        assert [vm.status for vm in world.fake.vms] == ["stopped"] * 2
        cycle = [("pve", "start"), ("pve1", "start"), ("pve", "shutdown"), ("pve1", "shutdown")]
        assert world.commands() == cycle * 2

    def test_one_absent_and_one_running_need_nothing(self):
        world = World(running=True)
        where = Where("w", world, (SCRATCH, DEV_VM))
        assert world.executor(world.plan(where)).run(unattended=True) is Outcome.DONE
        assert where.seen == [("run", (ABSENT, "pve/919"), ("running",))]
        assert world.commands() == []


class Skipping(Where):
    """A Where step whose undo skips a host that does not answer; told: the VMs its undo was told
    did not come up, per undo."""

    def __init__(self, id, world, guests=(DEV_VM,), **kwargs):
        super().__init__(id, world, guests, **kwargs)
        self.told = []

    def undo_skips(self, ctx):
        return True

    def undo(self, ctx):
        self.told.append(dict(ctx.down))
        return super().undo(ctx)


class TestAnUndoThatSkipsWhatDoesNotAnswer:
    def failed(self, world, *steps):
        """The executor of a plan of these steps that failed at a last one, its VMs shut down."""
        executor = world.executor(world.plan(*steps, Tool("z", world.journal, fail=1)))
        assert executor.run() is Outcome.FAILED
        assert world.vm.status == "stopped"
        return executor

    def test_it_runs_without_a_vm_that_does_not_come_up_told_why(self):
        world = World()
        world.fake.vms.append(FakeVm(SCRATCH, 990, "pve1"))
        step = Skipping("s", world, (DEV_VM, SCRATCH))
        executor = self.failed(world, step)
        world.vm.agent = None
        assert executor.abort() is Outcome.ROLLED_BACK
        assert step.seen[-1] == ("undo", (ABSENT, "pve1/990"), ("running", "running"))
        assert step.told == [{DEV_VM: f"{DEV_VM} did not answer within 15 min: {NO_AGENT}"}]
        assert [vm.status for vm in world.fake.vms] == ["stopped"] * 2

    def test_one_that_comes_up_is_not_left_out(self):
        world = World()
        step = Skipping("s", world)
        assert self.failed(world, step).abort() is Outcome.ROLLED_BACK
        assert step.seen[-1] == ("undo", ("pve/919",), ("running",)) and step.told == [{}]

    def test_any_other_undo_fails_at_the_vm_also_after_one_that_ran_without_it(self):
        world = World()
        strict, skipping = Where("strict", world), Skipping("skipping", world)
        executor = self.failed(world, strict, skipping)
        world.fake.refused = {"start"}
        assert executor.abort() is Outcome.ROLLBACK_FAILED
        assert [action for action, *_ in skipping.seen] == ["run", "undo"]
        assert [action for action, *_ in strict.seen] == ["run"]
        failed = world.recorder.failures()[-1]
        assert (failed.step, failed.error) == (
            strict,
            "qm start 919 on pve exited 255: start failed: refused",
        )
        world.fake.refused = set()
        assert executor.run() is Outcome.ROLLED_BACK  # the rollback goes on once the VM comes up
        assert strict.seen[-1] == ("undo", ("pve/919",), ("running",))

    def test_the_step_s_run_never_goes_without_the_vm(self):
        world = World()
        step = Skipping("s", world)
        plan = world.plan(step)
        put_flight(world.bao, "random", LEAF, ["token"], "s")
        world.fake.refused = {"start"}
        assert world.executor(plan).run() is Outcome.FAILED
        assert step.seen == []

    def test_a_staging_leaf_it_cannot_write_fails_it_with_the_vm_up_or_not(self):
        world = World()
        step = Skipping("s", world)
        executor = self.failed(world, step)
        run = world.fake.run

        def refusing(host, remote, stdin):
            world.bao.refuse["POST", f"kv/data/{STAGING}"] = 403
            return run(host, remote, stdin)

        world.fake.run = refusing
        assert executor.abort() is Outcome.ROLLBACK_FAILED
        assert world.recorder.failures()[-1].error.startswith(f"POST kv/data/{STAGING}: HTTP 403")
        assert step.told == []


class Key:
    """The rotator's Ansible key files, whose leaf cannot be read from the fails_from'th time on."""

    def __init__(self, fails_from=None):
        self.fails_from = fails_from
        self.follows = 0

    def follow(self, bao):
        self.follows += 1
        if self.fails_from is not None and self.follows >= self.fails_from:
            raise OpenBaoError("iac/ansible-ssh-key#private cannot be read", 404)


class TestAVmLeftUp:
    def left_up(self):
        """A world whose last plan rotated the leaf and could not shut the VM down, a day ago."""
        world = World()
        world.fake.refused = {"shutdown"}
        assert world.executor(world.plan(world.on("a"))).run() is Outcome.DONE
        assert world.vm.status == "running" and set(left_up_of(world.bao)) == {DEV_VM}
        world.fake.refused = set()
        world.fake.calls.clear()
        world.now += DAY
        return world

    @pytest.mark.parametrize(
        ("steps", "how", "outcome", "in_flight"),
        [
            (lambda w: [w.on("a")], "run", Outcome.DONE, False),
            (lambda w: [w.on("a")], "skip", Outcome.SKIPPED, False),
            (lambda w: [w.on("a", fail=1)], "run", Outcome.FAILED, True),
            (lambda w: [w.on("a"), Confirm("c")], "run", Outcome.EXITED, True),
            (lambda w: [w.on("a", fail=1)], "abort", Outcome.ROLLED_BACK, False),
            (lambda w: [w.on("a", fail=1, undo_fail=1)], "abort", Outcome.ROLLBACK_FAILED, True),
        ],
        ids=lambda value: str(value) if isinstance(value, Outcome) else "",
    )
    def test_whatever_the_outcome_a_record_of_it_stands_in_the_run_state(
        self, steps, how, outcome, in_flight
    ):
        world = World(boots=how != "skip")
        world.fake.refused = {"shutdown"}
        executor = world.executor(world.plan(*steps(world)), Abandon.EXIT)
        ended = executor.run(unattended=how != "run")
        assert (executor.abort() if how == "abort" else ended) is outcome
        assert world.vm.status == "running"
        assert executor.settled == [f"{DEV_VM} is not shut down: {REFUSED}"]
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW, REFUSED)}
        assert (flight_of(world.bao, LEAF) is not None) is in_flight
        if in_flight:
            assert RECORD not in world.bao.data(STAGING)

    def test_the_record_is_there_before_the_staging_leaf_is_destroyed(self):
        world = World()
        world.fake.refused = {"shutdown"}
        world.executor(world.plan(world.on("a"))).run()
        writes = [w for w in world.bao.writes() if w[1] != "kv/data/rotator/lock"]
        assert writes[-1][:2] == ("DELETE", f"kv/metadata/{STAGING}")
        assert [RECORD in w[3]["data"] for w in writes[-3:-1] if w[1] == f"kv/data/{STAGING}"] == [
            False
        ]
        assert f"vm:{DEV_VM}" in writes[-3][3]["data"] and writes[-3][1] == f"kv/data/{STATE_LEAF}"

    def test_the_next_plan_with_a_step_on_it_shuts_it_down_at_its_end_and_the_record_goes(self):
        world = self.left_up()
        put_left_up(world.bao, SCRATCH)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        assert world.commands() == [("pve", "shutdown")] and world.vm.status == "stopped"
        assert executor.settled == [f"{DEV_VM} shut down on pve"]
        (finished,) = [
            e for e in world.recorder.events if e.step.id == START and isinstance(e, Finished)
        ]
        assert finished.detail == (
            f"{DEV_VM} runs on pve: left up by an earlier plan, it is shut down after this one"
        )
        assert set(left_up_of(world.bao)) == {SCRATCH}  # no VM of this plan

    def test_a_plan_with_no_step_on_it_leaves_it_and_its_record(self):
        world = self.left_up()
        assert world.executor(world.plan(Tool("t", world.journal))).run() is Outcome.DONE
        assert world.fake.calls == [] and set(left_up_of(world.bao)) == {DEV_VM}
        assert state_of(world.bao, LEAF).stamps == {"token": "2026-10-06"}

    def test_a_retry_of_the_plan_that_left_it_up_shuts_it_down(self):
        world = World()
        world.fake.refused = {"shutdown"}
        executor = world.executor(world.plan(world.on("a", fail=1)))
        assert executor.run() is Outcome.FAILED
        world.fake.refused = set()
        assert executor.run() is Outcome.DONE
        assert world.vm.status == "stopped" and left_up_of(world.bao) == {}

    def test_unattended_it_stays_up_for_the_rollback_that_follows_a_failure(self):
        world = self.left_up()
        executor = world.executor(world.plan(world.on("a"), Tool("b", world.journal, fail=1)))
        assert executor.run(unattended=True) is Outcome.FAILED
        assert world.commands() == [] and executor.settled == []
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.commands() == [("pve", "shutdown")] and left_up_of(world.bao) == {}

    def test_left_up_again_the_record_keeps_when_it_first_was_and_says_why_it_is_now(self):
        world = self.left_up()
        world.fake.refused = {"shutdown"}
        world.executor(world.plan(world.on("a"))).run()
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW, REFUSED)}
        plan = world.plan(Tool("t", world.journal, fail=1), world.on("a"))
        world.fake.down = set(PVE_NODES)
        assert world.executor(plan).run() is Outcome.FAILED
        (left,) = left_up_of(world.bao).values()
        assert left.since == NOW and left.why.startswith("no PVE node lists the cluster's VMs: ")

    def test_one_somebody_else_started_again_is_left_running_and_the_record_goes(self):
        world = self.left_up()
        world.vm.since = NOW + DAY / 2
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        assert world.commands() == [] and world.vm.status == "running"
        assert executor.settled == [f"{DEV_VM} was started again by somebody else: left running"]
        details = [e.detail for e in world.recorder.events if isinstance(e, Finished)]
        assert details[0] == f"{DEV_VM} runs on pve: left running"
        assert left_up_of(world.bao) == {}

    def test_one_somebody_else_restarted_seconds_ago_is_left_running(self):
        world = self.left_up()
        world.clock.sleep(REPORTS)
        assert world.pve.find(DEV_VM).uptime == DAY.total_seconds()
        world.vm.since = world.now - datetime.timedelta(seconds=5)
        executor = world.executor(world.plan(world.on("a")))
        assert executor.run() is Outcome.DONE
        assert world.pve.find(DEV_VM).uptime == DAY.total_seconds()
        assert world.commands() == [] and world.vm.status == "running"
        assert executor.settled == [f"{DEV_VM} was started again by somebody else: left running"]
        assert left_up_of(world.bao) == {}

    @pytest.mark.parametrize(("after", "ours"), [(50, True), (70, False)])
    def test_a_start_that_reads_as_up_to_a_minute_after_the_record_is_the_rotator_s(
        self, after, ours
    ):
        world = self.left_up()
        world.vm.since = NOW + datetime.timedelta(seconds=after)
        world.executor(world.plan(world.on("a"))).run()
        assert (world.vm.status == "stopped") is ours
        assert left_up_of(world.bao) == {}

    def test_one_found_stopped_is_started_for_the_plan_and_left_up_anew(self):
        world = self.left_up()
        world.vm.status = "stopped"
        world.answering = False
        world.fake.refused = {"shutdown"}
        world.executor(world.plan(world.on("a"))).run()
        assert world.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW + DAY, REFUSED)}
        world.now += DAY
        world.fake.refused = set()
        world.executor(world.plan(world.on("a"))).run()
        assert world.vm.status == "stopped" and left_up_of(world.bao) == {}

    @pytest.mark.parametrize("gone", [True, False])
    def test_one_that_is_gone_or_stopped_at_the_end_loses_its_record(self, gone):
        world = self.left_up()
        world.vm.status = "stopped"
        world.fake.vms = [] if gone else [world.vm]
        plan = world.plan(Tool("t", world.journal, fail=1), world.on("a"))
        put_flight(world.bao, "random", LEAF, ["token"], "t")
        executor = world.executor(plan)
        assert executor.run() is Outcome.FAILED
        assert executor.settled == [
            f"{DEV_VM} does not exist" if gone else f"{DEV_VM} is stopped already"
        ]
        assert left_up_of(world.bao) == {} and world.commands() == []


class TestWhatGoesWrongWithAShutdown:
    """Each is a line of the run, whose plan ends as it would have."""

    def ends(self, world, rolls_back, *, before_the_end=lambda: None, key=None):
        """Runs a plan to its stamp, or to its rollback's last undo; before_the_end comes as its
        last step or undo runs."""
        executor = world.executor(world.plan(world.on("a", fail=int(rolls_back))), ansible_key=key)
        event = world.recorder.event

        def watched(e):
            last = ("kv.write", Action.UNDO) if rolls_back else ("kv.stamp", Action.RUN)
            if (e.step.id, getattr(e, "action", None)) == last:
                before_the_end()
            event(e)

        world.recorder.event = watched
        ran = executor.run(unattended=rolls_back)
        outcome = executor.abort() if rolls_back else ran
        assert outcome is (Outcome.ROLLED_BACK if rolls_back else Outcome.DONE)
        assert flight_of(world.bao, LEAF) is None
        assert state_of(world.bao, LEAF).status == ("failed" if rolls_back else "ok")
        return executor

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_no_pve_node_answers(self, rolls_back):
        world = World()
        executor = self.ends(
            world, rolls_back, before_the_end=lambda: world.fake.down.update(PVE_NODES)
        )
        (line,) = executor.settled
        assert line.startswith(f"{DEV_VM} is not shut down: no PVE node lists the cluster's VMs: ")
        assert line.endswith(left_up_of(world.bao)[DEV_VM].why)

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_the_inventory_that_names_the_nodes_cannot_be_read(self, tmp_path, rolls_back):
        world = World()
        gone = tmp_path / "hosts.yml"
        executor = self.ends(
            world, rolls_back, before_the_end=lambda: setattr(world.pve, "inventory", gone)
        )
        why = f"no PVE node to ask for {DEV_VM}: {GONE.format(gone)}"
        assert executor.settled == [f"{DEV_VM} is not shut down: {why}"]
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW, why)}
        assert world.vm.status == "running"

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_the_login_key_cannot_be_read(self, rolls_back):
        counted = Key()
        self.ends(World(), rolls_back, key=counted)
        world = World()
        executor = self.ends(world, rolls_back, key=Key(fails_from=counted.follows))
        why = "iac/ansible-ssh-key#private cannot be read"
        assert executor.settled == [f"{DEV_VM} is not shut down: {why}"]
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW, why)}
        assert world.vm.status == "running" and world.commands() == [("pve", "start")]

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_its_node_is_offline_and_pve_lists_the_vm_without_its_name(self, rolls_back):
        world = World()
        executor = self.ends(
            world, rolls_back, before_the_end=lambda: world.fake.offline.add("pve")
        )
        assert executor.settled == [f"{DEV_VM} is not shut down: {NOT_SHOWN}"]
        assert left_up_of(world.bao) == {DEV_VM: LeftUp(NOW, NOT_SHOWN)}

    def refuse_at_the_shutdown(self, world, path):
        """OpenBao refuses the writes of the leaf once PVE is asked to shut the VM down."""
        run = world.fake.run

        def refusing(host, remote, stdin):
            if "shutdown" in remote:
                world.bao.refuse["POST", f"kv/data/{path}"] = 403
            return run(host, remote, stdin)

        world.fake.run = refusing

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_the_record_s_write_is_refused(self, rolls_back):
        world = World()
        world.fake.refused = {"shutdown"}
        self.refuse_at_the_shutdown(world, STATE_LEAF)
        executor = self.ends(world, rolls_back)
        (line,) = executor.settled
        assert line == (
            f"{DEV_VM} is not shut down: {REFUSED}. That is not recorded in the run state: POST "
            f"kv/data/{STATE_LEAF}: HTTP 403: 1 error occurred: * permission denied"
        )
        assert left_up_of(world.bao) == {}

    def test_the_record_s_write_is_refused_and_the_plan_stays_in_flight_with_its_own(self):
        world = World()
        world.fake.refused = {"shutdown"}
        self.refuse_at_the_shutdown(world, STATE_LEAF)
        executor = world.executor(world.plan(world.on("a", fail=1)))
        assert executor.run() is Outcome.FAILED
        assert world.bao.data(STAGING)[RECORD] == "pve"
        world.fake.refused = set()
        del world.fake.run
        world.bao.refuse.clear()
        assert executor.run() is Outcome.DONE
        assert world.vm.status == "stopped"

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_a_record_that_cannot_be_dropped_stands_until_it_can(self, rolls_back):
        world = World(running=True)
        left = put_left_up(world.bao, DEV_VM)
        self.refuse_at_the_shutdown(world, STATE_LEAF)
        executor = self.ends(world, rolls_back)
        (line,) = executor.settled
        assert line.startswith(f"{DEV_VM} shut down on pve. That is not recorded in the run state:")
        assert world.vm.status == "stopped" and left_up_of(world.bao) == {DEV_VM: left}

    @pytest.mark.parametrize("rolls_back", [False, True])
    def test_the_plan_s_own_record_of_the_start_cannot_be_dropped(self, rolls_back):
        world = World()
        self.refuse_at_the_shutdown(world, STAGING)
        executor = self.ends(world, rolls_back)
        shut, kept = executor.settled
        assert shut == f"{DEV_VM} shut down on pve"
        assert kept.startswith(f"{DEV_VM}: the plan's record of its start is not gone: POST ")


class TestAVmOnAnOfflineNode:
    def test_its_start_fails_the_plan_and_hands_no_step_an_absent_vm(self):
        world = World()
        world.fake.offline = {"pve"}
        where = Where("w", world)
        executor = world.executor(world.plan(where))
        assert executor.run(unattended=True) is Outcome.FAILED
        assert world.recorder.failures()[0].error == NOT_SHOWN
        assert where.seen == [] and world.commands() == []
        assert executor.abort() is Outcome.CANCELLED

    def test_one_the_list_names_is_found_all_the_same(self):
        world = World(running=True)
        world.fake.vms += [FakeVm("srvceph1", 101, "pve1"), FakeVm("srvceph2", 102, "pve2")]
        world.fake.offline = {"pve1", "pve2"}
        found = world.pve.find(DEV_VM)
        assert (found.node, found.vmid, found.status) == ("pve", 919, "running")
        with pytest.raises(StepFailed, match=r"lists the VMs on pve1, pve2 without their names"):
            world.pve.find(SCRATCH)
