"""The operator-password kind (design §6) over the seed's rotator/operator-password, the password of
the operator's own Linux account: the hosts are the Ansible inventory's group operator_password, the
VMs among them that may be off reached through their PVE node's guest agent and the others over SSH,
read for each plan, and a group without hosts gives no plan. Before it asks for anything the plan
starts those VMs and checks that the leaf holds a password that can be set back and that every host
lets the rotator in, and says what is missing; then it asks once for the new password, sets it on
every host and writes the leaf last. A failure sets the password the leaf held back on each host the
plan changed, by both ways, and leaves the others alone; a host that is down stops the rollback, and
a Retry finishes it. No command line and no text of the run has a password. The night never starts
the plan and says that it is due; the operator's entry and the seed's apply bring it to the
screen."""

import json

import pytest
from fake_openbao import FakeOpenBao
from fake_pve import FakePve, FakeVm
from fixtures import annotated
from plans import Recorder, client, fake_of, flight_of, lock, run_state, state_of
from test_activation import ticking
from test_kinds import KINDS
from test_listing import seed_store
from test_nightly import Night
from test_nightly import world as night_world
from test_vmsteps import Clock

from secret_rotator import annotate as ann
from secret_rotator.ansiblesteps import Ran
from secret_rotator.audit import audit, live_store
from secret_rotator.contract import MARKER_VALUE
from secret_rotator.executor import Abandon, Executor, Outcome
from secret_rotator.kinds.operator_password import USER, OperatorPassword
from secret_rotator.listing import listed
from secret_rotator.model import Action, Actor
from secret_rotator.opsteps import CredentialRequest
from secret_rotator.plan import PlanError, make, of_leaf
from secret_rotator.sshsteps import CHPASSWD, LONGEST, REACH, SshSetPassword
from secret_rotator.vmsteps import Pve

SEED = ann.load_seed(ann.DEFAULT_SEED)
KIND = "operator-password"
LEAF = "rotator/operator-password"
KEY = "password"
OLD = "SECRET-present-password"
NEW = "SECRET-typed-password"
# The shape of Ansible's inventories/prd/hosts.yml: the group's children defined elsewhere, a VM
# that may be off and is not in the group, and one that is always up and is neither.
INVENTORY_TEXT = """\
all:
  children:
    proxmox: {hosts: {pve: , pve1: , pve2: }}
    k8s_prd: {hosts: {srvk8s1: , srvk8s2: , srvk8s3: , srvk8s4: }}
    k8s_dev: {hosts: {srvk8sdev: }}
    ceph_prd: {hosts: {srvceph1: }}
    openbao: {hosts: {srvvault1: , srvvault2: , srvvault3: }}
    iac_agent: {hosts: {srviac: }}
    workstations: {hosts: {wrkdev: }}
    ansible_key:
      children:
        ansible_key_always_up:
          children: {proxmox: , k8s_prd: , ceph_prd: , openbao: , iac_agent: }
        ansible_key_may_be_off:
          hosts: {srvk8sdev: , wrkdev: , wrkscratchk8s1: }
    operator_password:
      children: {proxmox: , k8s_prd: , k8s_dev: , openbao: , iac_agent: , workstations: }
"""
VMS = ("srvk8sdev", "wrkdev")
OVER_SSH = (
    *("pve", "pve1", "pve2", "srviac"),
    *("srvk8s1", "srvk8s2", "srvk8s3", "srvk8s4"),
    *("srvvault1", "srvvault2", "srvvault3"),
)
ALL = sorted((*OVER_SSH, *VMS))
HELD, REACHED = "operator_password.held", "operator_password.reach"
STARTS = [f"vm.start:{vm}" for vm in VMS]
ASK = f"operator.credential:{KEY}"
SETS = [
    *(f"operator_password.set_in_vm:{USER}@{vm}" for vm in VMS),
    *(f"ssh.set_password:{USER}@{host}" for host in OVER_SSH),
]
ENTER = (
    f"Enter {USER}'s present password there first: a failed renewal sets it back on the hosts it "
    f"changed"
)
UNREACHABLE = Ran(255, "ssh: connect to host srvk8s2 port 22: No route to host\n")
REFUSED = Ran(255, "ansible@srvk8s2: Permission denied (publickey).\n")
NO_SUDO = Ran(1, "sudo: a password is required\n")
NO_ROUTE = (
    "ssh to srvk8s2 as ansible failed: ssh: connect to host srvk8s2 port 22: No route to host"
)


class Account:
    """The account on one host, which chpasswd sets: `<user>:<password>` on its stdin. echoes: it
    fails after setting nothing, saying what it was given."""

    def __init__(self, sets, host):
        self.sets = sets  # every set on any host, in order: (host, password)
        self.host = host
        self.password = OLD
        self.echoes = False

    def chpasswd(self, stdin):
        """(exit code, stderr)."""
        user, _, password = stdin.removesuffix("\n").partition(":")
        assert user == USER and stdin.endswith("\n")
        if self.echoes:
            return 1, f"chpasswd: cannot set {stdin.strip()}\nchpasswd: {stdin.strip()} refused\n"
        self.password = password
        self.sets.append((self.host, password))
        return 0, ""

    def agent(self, command, stdin):
        """The guest agent of the VM the account is on (FakeVm.agent)."""
        assert command[:2] == ("timeout", "50"), command
        if command[2:] == ("true",):
            assert stdin == ""
            return 0, "", ""
        assert command[2:] == ("chpasswd",), command
        code, err = self.chpasswd(stdin)
        return code, "", err


class Hosts:
    """The hosts over SSH, as Ssh.run reaches them: `sudo -n true` and `sudo -n chpasswd`."""

    bound = 60

    def __init__(self, accounts):
        self.accounts = accounts
        self.fails = {}  # host -> what ssh answers there, whatever the command
        self.drops = set()  # hosts whose chpasswd runs and whose connection goes before it answers
        self.calls = []  # (host, remote)

    def run(self, host, remote, stdin):
        self.calls.append((host, tuple(remote)))
        if host in self.fails:
            return self.fails[host]
        if remote == REACH:
            assert stdin == ""
            return Ran(0, "")
        assert remote == CHPASSWD, remote
        code, err = self.accounts[host].chpasswd(stdin)
        if host in self.drops:
            return Ran(255, f"Connection to {host} closed by remote host.\n")
        return Ran(code, err)


class World:
    """The seed's store on the fake OpenBao, the leaf holding the present password; the account on
    each of the 13 hosts with it; srvk8sdev stopped on pve and wrkdev running on pve1."""

    def __init__(self, tmp_path):
        self.store = seed_store()
        self.bao = fake_of(self.store, {LEAF: {KEY: OLD}})
        self.sets = []
        self.accounts = {host: Account(self.sets, host) for host in ALL}
        self.hosts = Hosts(self.accounts)
        clock = Clock()
        self.dev = FakeVm("srvk8sdev", 919, "pve", agent=self.accounts["srvk8sdev"].agent)
        self.wrk = FakeVm("wrkdev", 112, "pve1", "running", agent=self.accounts["wrkdev"].agent)
        self.pve = FakePve([self.dev, self.wrk])
        self.inventory = tmp_path / "hosts.yml"
        self.inventory.write_text(INVENTORY_TEXT)
        self.client = Pve(self.pve, inventory=self.inventory, sleep=clock.sleep, clock=clock.clock)
        self.kinds = {KIND: OperatorPassword(self.inventory)}

    def plan(self):
        return make(
            self.kinds, LEAF, KIND, [KEY], audit(self.store), ssh=self.hosts, pve=self.client
        )

    def executor(self, *answers):
        self.recorder = Recorder(*answers)
        return Executor(
            client(self.bao),
            self.plan(),
            self.recorder,
            lock(self.bao),
            state=run_state(self.bao),
            dry_run=False,
            clock=ticking(),
        )

    def held(self):
        return self.bao.data(LEAF)[KEY]

    def passwords(self):
        return {host: account.password for host, account in self.accounts.items()}

    def failure(self):
        return self.recorder.failures()[-1]

    def undone(self):
        """The ids of the steps the rollback undid, in order."""
        return [id for how, id, action in self.recorder.lines() if (how, action) == UNDONE]

    def shown(self):
        """Every detail, error and technical text the run reported, and every command line."""
        texts = [
            getattr(e, name, "")
            for e in self.recorder.events
            for name in ("detail", "error", "technical")
        ]
        return "\n".join(
            [*texts, *(" ".join(remote) for _, remote in [*self.hosts.calls, *self.pve.calls])]
        )


UNDONE = ("ok", Action.UNDO)


def ids(plan):
    return [step.id for step in plan.steps]


class TestTheSeed:
    def test_the_leaf_is_yearly_activates_nothing_and_is_no_marker_leaf(self):
        ((key, entry),) = audit(seed_store()).entries[LEAF].items()
        assert (key, entry.kind, entry.args) == (KEY, KIND, {})
        assert (entry.interval, entry.activate) == (365, ())
        assert LEAF not in SEED.markers

    def test_the_kind_rotates_no_key_of_another_name(self):
        entries = ann.expand(SEED.leaves[LEAF], {"pasword"})
        assert entries == {}
        store = seed_store()
        store[LEAF].keys = {"pasword"}
        assert any("missing" in f.message for f in audit(store).findings if f.leaf == LEAF)

    def test_an_arg_is_named(self):
        assert OperatorPassword().args_problems({"user": "root"}) == [
            "user: operator-password takes no args"
        ]


class TestTheHosts:
    def test_they_are_the_inventory_s_group_the_vms_that_may_be_off_told_apart(self, tmp_path):
        kind = World(tmp_path).kinds[KIND]
        assert kind.hosts() == (tuple(ALL), VMS)
        assert len(ALL) == 13

    def test_a_host_added_or_moved_is_so_in_the_next_plan(self, tmp_path):
        world = World(tmp_path)
        world.inventory.write_text(
            INVENTORY_TEXT.replace("srvk8s4: }", "srvk8s4: , srvk8s5: }").replace(
                "{srvk8sdev: , wrkdev: ,", "{srvk8sdev: ,"
            )
        )
        plan = world.plan()
        assert f"ssh.set_password:{USER}@srvk8s5" in ids(plan)
        assert f"ssh.set_password:{USER}@wrkdev" in ids(plan)
        assert "14 hosts" in plan.description

    def test_without_a_vm_that_may_be_off_all_are_reached_over_ssh(self, tmp_path):
        world = World(tmp_path)
        world.inventory.write_text(
            "all: {children: {operator_password: {hosts: {srviac: , pve: }}, "
            "ansible_key_may_be_off: {hosts: {srvk8sdev: }}}}\n"
        )
        plan = world.plan()
        sets = [f"ssh.set_password:{USER}@{host}" for host in ("pve", "srviac")]
        assert ids(plan) == [HELD, REACHED, ASK, *sets, "kv.write", "kv.stamp"]
        assert plan.description.endswith("2 hosts and writes it to the leaf.")

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            (None, "cannot be read: No such file or directory"),
            ("all: {children: {proxmox: }}\n", "has no group operator_password"),
            (
                "all: {children: {operator_password: , ansible_key_may_be_off: }}\n",
                "has no host in operator_password",
            ),
            (
                "all: {children: {operator_password: {hosts: {pve: }}}}\n",
                "has no group ansible_key_may_be_off",
            ),
        ],
    )
    def test_an_inventory_that_does_not_name_them_gives_no_plan(self, tmp_path, text, why):
        world = World(tmp_path)
        world.inventory.unlink()
        if text is not None:
            world.inventory.write_text(text)
        with pytest.raises(PlanError) as e:
            world.plan()
        assert str(e.value) == f"{LEAF}: the Ansible inventory {world.inventory} {why}"
        assert world.hosts.calls == [] and world.pve.calls == []

    def test_the_registered_kind_reads_the_default_inventory(self):
        assert KINDS[KIND].inventory is None
        assert KINDS[KIND].hosts() == (("pve", "pve1", "pve2", "srvk8sdev"), ("srvk8sdev",))


class TestThePlan:
    def test_it_checks_asks_sets_every_host_and_writes_last(self, tmp_path):
        plan = World(tmp_path).plan()
        assert ids(plan) == [*STARTS, HELD, REACHED, ASK, *SETS, "kv.write", "kv.stamp"]
        assert [step.id for step in plan.steps if step.actor is Actor.OPERATOR] == [ASK]
        assert plan.needs_operator  # so the nightly run never starts it

    def test_each_set_takes_its_host_s_way_and_has_an_undo(self, tmp_path):
        world = World(tmp_path)
        sets = world.plan().steps[5:18]
        assert [step.vms for step in sets] == [*((vm,) for vm in VMS), *[()] * 11]
        assert all(isinstance(step, SshSetPassword) for step in sets[2:])
        assert all(step.mutates and step.logs_in and step.undo for step in sets)
        assert [step.title for step in sets] == [
            f"set {USER}'s password on {host}" for host in (*VMS, *OVER_SSH)
        ]

    def test_the_question_says_what_it_is_for_where_it_is_set_and_that_roboform_takes_it(
        self, tmp_path
    ):
        plan = World(tmp_path).plan()
        ask = plan.steps[4]
        assert ask.title == f"Choose a new password for your Linux account {USER} and enter it"
        assert ask.instruction == (
            f"The password {USER} takes sudo with, and logs in with on a console, on all 13 hosts: "
            f"{', '.join(ALL)}. Put it in RoboForm too: it is your way in when OpenBao is down."
        )
        assert plan.ask == "type the new password"
        assert plan.description == (
            f"You choose a new password for your Linux account {USER} and type it, and put it in "
            f"RoboForm. The tool sets it on the account's 13 hosts and writes it to the leaf. "
            f"srvk8sdev or wrkdev is started for it when it is off, and shut down again after."
        )

    def test_secret_rotator_plan_builds_it_for_the_leaf(self, tmp_path):
        world = World(tmp_path)
        (planned,), unplanned = of_leaf(LEAF, world.store, audit(world.store), world.kinds)
        assert (planned.kind, planned.keys, planned.error, unplanned) == (KIND, (KEY,), "", {})
        assert ids(planned.plan) == ids(world.plan())


class TestBeforeItAsks:
    def stopped(self, world, step):
        """The error the plan stopped with at the step: nothing asked, no password set, srvk8sdev
        off again; and an abort has nothing to roll back."""
        executor = world.executor()
        assert executor.run() is Outcome.FAILED
        failure = world.failure()
        assert failure.step.id == step
        assert world.recorder.asked == [] and world.sets == []
        assert world.dev.status == "stopped"
        assert executor.abort() is Outcome.CANCELLED
        assert world.sets == [] and flight_of(world.bao, LEAF) is None
        return failure.error

    @pytest.mark.parametrize(
        ("held", "why"),
        [
            ({}, f"{LEAF} holds no {KEY}"),
            ({"username": "x"}, f"{LEAF} holds no {KEY}"),
            ({KEY: ""}, f"{LEAF} holds no {KEY}"),
            ({KEY: MARKER_VALUE}, f"{LEAF}#{KEY} holds the marker text, not a password"),
            (
                {KEY: f"{OLD}\n"},
                f"what {LEAF}#{KEY} holds is empty or more than one line, which chpasswd refuses",
            ),
            (
                {KEY: "x" * (LONGEST + 1)},
                f"what {LEAF}#{KEY} holds is longer than 511 bytes, which chpasswd refuses",
            ),
        ],
    )
    def test_a_leaf_that_holds_no_password_to_set_back(self, tmp_path, held, why):
        world = World(tmp_path)
        world.bao.leaves[LEAF]["data"] = held
        assert self.stopped(world, HELD) == f"{why}. {ENTER}"
        assert OLD not in world.shown() and "xxx" not in world.shown()
        assert world.hosts.calls == []

    def test_a_leaf_gone_since_the_plan_was_listed(self, tmp_path):
        world = World(tmp_path)
        executor = world.executor()
        del world.bao.leaves[LEAF]
        assert executor.run() is Outcome.FAILED
        assert (world.failure().step.id, world.failure().error) == (
            HELD,
            f"there is no leaf {LEAF}, or its current version is deleted. {ENTER}",
        )
        assert world.recorder.asked == [] and world.sets == []

    def test_a_leaf_that_is_not_there_has_no_plan(self, tmp_path):
        world = World(tmp_path)
        del world.store[LEAF]
        with pytest.raises(PlanError, match=f"^{LEAF}: no such leaf"):
            world.plan()

    @pytest.mark.parametrize(
        ("answer", "why"),
        [
            (UNREACHABLE, NO_ROUTE),
            (
                REFUSED,
                "ssh to srvk8s2 as ansible failed: ansible@srvk8s2: Permission denied (publickey).",
            ),
            (NO_SUDO, "sudo -n true on srvk8s2 exited 1: sudo: a password is required"),
            (Ran(None, ""), "ssh to srvk8s2 did not finish within 60 s"),
        ],
    )
    def test_a_host_that_does_not_answer_or_let_it_in(self, tmp_path, answer, why):
        world = World(tmp_path)
        world.hosts.fails["srvk8s2"] = answer
        assert self.stopped(world, REACHED) == why

    def test_a_vm_pve_does_not_list(self, tmp_path):
        world = World(tmp_path)
        world.pve.vms.remove(world.wrk)
        assert self.stopped(world, REACHED) == (
            "wrkdev does not exist: the PVE cluster does not list it"
        )

    def test_a_vm_whose_guest_agent_does_not_answer(self, tmp_path):
        world = World(tmp_path)
        world.wrk.agent = None
        assert self.stopped(world, "vm.start:wrkdev") == (
            "wrkdev did not answer within 15 min: its guest agent does not answer: qm guest cmd "
            "112 ping on pve1 exited 255: QEMU guest agent is not running"
        )

    def test_every_host_is_tried_and_each_that_failed_is_named(self, tmp_path):
        world = World(tmp_path)
        world.hosts.fails = {"srvk8s2": UNREACHABLE, "srvvault3": NO_SUDO}
        world.wrk.agent = lambda command, stdin: (1, "", "true: cannot execute")
        assert self.stopped(world, REACHED) == (
            f"true in wrkdev exited 1: true: cannot execute; {NO_ROUTE}; sudo -n true on srvvault3 "
            f"exited 1: sudo: a password is required"
        )
        assert [host for host, _ in world.hosts.calls] == list(OVER_SSH)

    def test_once_what_was_missing_is_there_a_retry_goes_on(self, tmp_path):
        world = World(tmp_path)
        world.hosts.fails["srvk8s2"] = UNREACHABLE
        assert world.executor().run() is Outcome.FAILED
        world.hosts.fails.clear()
        assert world.executor({KEY: NEW}).run() is Outcome.DONE
        assert world.passwords() == dict.fromkeys(ALL, NEW)


class TestARenewal:
    def test_it_asks_once_and_leaves_every_host_and_the_leaf_on_the_new_password(self, tmp_path):
        world = World(tmp_path)
        assert world.executor({KEY: NEW}).run() is Outcome.DONE
        ((step, request),) = world.recorder.asked
        assert step == ASK and isinstance(request, CredentialRequest)
        assert [field.key for field in request.fields] == [KEY]
        assert world.sets == [(host, NEW) for host in (*VMS, *OVER_SSH)]
        assert world.passwords() == dict.fromkeys(ALL, NEW) and world.held() == NEW
        assert state_of(world.bao, LEAF).stamps == {KEY: "2026-10-05"}
        assert flight_of(world.bao, LEAF) is None

    def test_the_leaf_holds_the_old_password_until_every_host_has_the_new_one(self, tmp_path):
        world = World(tmp_path)
        seen = []
        real = Account.chpasswd

        def chpasswd(account, stdin):
            seen.append(world.held())
            return real(account, stdin)

        for account in world.accounts.values():
            account.chpasswd = lambda stdin, account=account: chpasswd(account, stdin)
        assert world.executor({KEY: NEW}).run() is Outcome.DONE
        assert seen == [OLD] * 13

    def test_a_vm_that_is_off_is_started_and_shut_down_and_a_running_one_left_running(
        self, tmp_path
    ):
        world = World(tmp_path)
        assert world.executor({KEY: NEW}).run() is Outcome.DONE
        assert world.pve.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert (world.dev.status, world.wrk.status) == ("stopped", "running")
        world = World(tmp_path)
        world.dev.status, world.wrk.status = "running", "stopped"
        assert world.executor({KEY: NEW}).run() is Outcome.DONE
        assert world.pve.commands() == [("pve1", "start"), ("pve1", "shutdown")]
        assert (world.dev.status, world.wrk.status) == ("running", "stopped")

    @pytest.mark.parametrize("new", [NEW, 'SECRET a:"b\\c" é'])
    def test_no_command_line_and_no_text_has_a_password(self, tmp_path, new):
        world = World(tmp_path)
        assert world.executor({KEY: new}).run() is Outcome.DONE
        assert world.passwords() == dict.fromkeys(ALL, new) and world.held() == new
        assert "chpasswd" in world.shown()
        assert new not in world.shown() and OLD not in world.shown()

    def test_left_at_the_question_it_shuts_the_vm_down_and_a_resume_finishes_it(self, tmp_path):
        world = World(tmp_path)
        assert world.executor(Abandon.EXIT).run() is Outcome.EXITED
        assert world.dev.status == "stopped" and world.sets == []
        assert world.executor({KEY: NEW}).run() is Outcome.DONE
        assert world.passwords() == dict.fromkeys(ALL, NEW) and world.held() == NEW
        assert world.dev.status == "stopped"

    def test_a_typed_password_chpasswd_refuses_changes_no_host(self, tmp_path):
        world = World(tmp_path)
        executor = world.executor({KEY: f"{NEW}\nroot:x"})
        assert executor.run() is Outcome.FAILED
        assert world.failure().error == (
            "the new password is empty or more than one line: refused for chpasswd"
        )
        assert executor.abort() is Outcome.CANCELLED
        assert world.sets == [] and world.held() == OLD


class TestARenewalThatFails:
    def test_a_host_that_goes_after_the_check_rolls_back_the_ones_before_it_alone(self, tmp_path):
        world = World(tmp_path)
        executor = world.executor({KEY: NEW})
        real = world.accounts["srvk8s1"].chpasswd

        def last_seen(stdin):
            world.hosts.fails["srvk8s2"] = UNREACHABLE
            return real(stdin)

        world.accounts["srvk8s1"].chpasswd = last_seen
        assert executor.run() is Outcome.FAILED
        assert world.failure().step.id == f"ssh.set_password:{USER}@srvk8s2"
        assert world.failure().error == NO_ROUTE
        changed = [*VMS, "pve", "pve1", "pve2", "srviac", "srvk8s1"]
        assert [host for host, password in world.passwords().items() if password == NEW] == (
            sorted(changed)
        )
        assert world.held() == OLD
        world.sets.clear()
        assert executor.abort() is Outcome.ROLLED_BACK  # srvk8s2 still unreachable
        assert world.sets == [(host, OLD) for host in reversed(changed)]
        assert world.passwords() == dict.fromkeys(ALL, OLD) and world.held() == OLD
        assert NEW not in world.shown() and OLD not in world.shown()

    @pytest.mark.parametrize("vm", VMS)
    def test_a_vm_whose_agent_goes_before_its_set_is_left_alone(self, tmp_path, vm):
        world = World(tmp_path)

        def answer(step, request):
            next(v for v in world.pve.vms if v.name == vm).agent = None
            return {KEY: NEW}

        executor = world.executor()
        world.recorder.ask = answer
        assert executor.run() is Outcome.FAILED
        assert world.failure().step.id == f"operator_password.set_in_vm:{USER}@{vm}"
        assert world.failure().error.endswith("exited 255: QEMU guest agent is not running")
        before = VMS[: VMS.index(vm)]
        assert world.sets == [(host, NEW) for host in before]
        world.sets.clear()
        assert executor.abort() is (Outcome.ROLLED_BACK if before else Outcome.CANCELLED)
        assert world.sets == [(host, OLD) for host in before]
        assert world.passwords() == dict.fromkeys(ALL, OLD) and world.held() == OLD

    @pytest.mark.parametrize("new", [NEW, 'SECRET a:"b\\c" é'])
    @pytest.mark.parametrize("host", ["wrkdev", "srviac"])
    def test_a_chpasswd_that_fails_is_told_without_the_password_and_its_host_set_back(
        self, tmp_path, host, new
    ):
        world = World(tmp_path)
        world.accounts[host].echoes = True
        executor = world.executor({KEY: new})
        assert executor.run() is Outcome.FAILED
        failure = world.failure()
        assert failure.step.host == host
        assert failure.error.endswith(f"exited 1: chpasswd: {USER}:<redacted> refused")
        assert f"cannot set {USER}:<redacted>" in failure.technical
        world.accounts[host].echoes = False
        world.sets.clear()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.sets[0] == (host, OLD)
        assert world.passwords() == dict.fromkeys(ALL, OLD)
        assert new not in world.shown() and OLD not in world.shown()

    def test_an_answer_of_qm_that_was_cut_off_is_kept_without_the_password(self, tmp_path):
        world = World(tmp_path)
        world.accounts["srvk8sdev"].echoes = True
        real = world.pve.run

        def run(host, remote, stdin):
            ran = real(host, remote, stdin)
            return Ran(0, ran.output.rstrip("}\n")) if remote[-1] == "chpasswd" else ran

        world.pve.run = run
        assert world.executor({KEY: 'SECRET a:"b\\c'}).run() is Outcome.FAILED
        failure = world.failure()
        assert failure.error == "chpasswd in srvk8sdev: qm printed no answer of the guest agent"
        assert f"cannot set {USER}:<redacted>" in failure.technical
        assert "SECRET" not in failure.technical

    def test_a_set_whose_answer_was_lost_is_set_back(self, tmp_path):
        world = World(tmp_path)
        world.hosts.drops.add("srvvault1")
        executor = world.executor({KEY: NEW})
        assert executor.run() is Outcome.FAILED
        assert world.accounts["srvvault1"].password == NEW
        world.hosts.drops.clear()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.passwords() == dict.fromkeys(ALL, OLD) and world.held() == OLD

    def test_a_leaf_that_cannot_be_written_sets_every_host_back(self, tmp_path):
        world = World(tmp_path)
        world.bao.refuse[("PATCH", f"kv/data/{LEAF}")] = 403
        executor = world.executor({KEY: NEW})
        assert executor.run() is Outcome.FAILED
        assert world.failure().step.id == "kv.write"
        assert world.passwords() == dict.fromkeys(ALL, NEW) and world.held() == OLD
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.passwords() == dict.fromkeys(ALL, OLD) and world.held() == OLD

    def test_a_failure_after_the_write_has_the_leaf_hold_the_old_password_again(self, tmp_path):
        world = World(tmp_path)
        world.bao.refuse[("GET", f"kv/metadata/{LEAF}")] = 403
        executor = world.executor({KEY: NEW})
        assert executor.run() is Outcome.FAILED
        assert world.failure().step.id == "kv.stamp" and world.held() == NEW
        world.bao.refuse.clear()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.passwords() == dict.fromkeys(ALL, OLD) and world.held() == OLD
        assert world.undone() == ["kv.write", *reversed(SETS)]
        # srvk8sdev was shut down after the run, and started again for its undo.
        assert world.pve.commands() == [("pve", "start"), ("pve", "shutdown")] * 2

    def test_a_host_that_is_down_stops_the_rollback_and_a_retry_finishes_it(self, tmp_path):
        world = World(tmp_path)
        world.accounts["srvvault3"].echoes = True
        executor = world.executor({KEY: NEW})
        assert executor.run() is Outcome.FAILED
        world.accounts["srvvault3"].echoes = False
        world.hosts.fails["srvk8s2"] = UNREACHABLE
        assert executor.abort() is Outcome.ROLLBACK_FAILED
        assert world.failure().error == NO_ROUTE
        assert world.accounts["srvk8s3"].password == OLD
        assert world.accounts["srvk8s2"].password == NEW
        assert world.accounts["srvk8s1"].password == NEW
        world.hosts.fails.clear()
        assert executor.run() is Outcome.ROLLED_BACK
        assert world.passwords() == dict.fromkeys(ALL, OLD) and world.held() == OLD

    def test_a_vm_that_does_not_come_up_keeps_no_other_host_from_its_old_password(self, tmp_path):
        world = World(tmp_path)
        world.accounts["pve"].echoes = True
        executor = world.executor({KEY: NEW})
        assert executor.run() is Outcome.FAILED
        world.accounts["pve"].echoes = False
        world.pve.refused.add("start")
        assert executor.abort() is Outcome.ROLLBACK_FAILED
        assert world.failure().step.id == f"operator_password.set_in_vm:{USER}@srvk8sdev"
        assert [host for host, password in world.passwords().items() if password != OLD] == [
            "srvk8sdev"
        ]
        world.pve.refused.clear()
        assert executor.run() is Outcome.ROLLED_BACK
        assert world.passwords() == dict.fromkeys(ALL, OLD)
        assert world.dev.status == "stopped"


class TestTheNight:
    def night(self):
        """A night whose store has the leaf with its entry, never stamped."""
        bao = night_world(due=())
        meta = annotated({KEY: {"kind": KIND, "interval": "365d", "activate": "none"}})
        bao.leaves[LEAF] = {"data": {KEY: OLD}, "meta": meta}
        night = Night(bao)
        night.pve = Pve(FakePve([FakeVm("srvk8sdev", 919, "pve")]))
        return night

    def test_with_the_kind_on_it_says_that_it_is_due_and_starts_nothing(self):
        night = self.night()
        assert night(kinds_enabled=frozenset({"random", KIND})) == 0
        line = f"Manual rotation of {KEY} at `{LEAF}` is due"
        assert night.telegram.messages == [f"Secret rotation, 2026-10-05\n{line}"]
        assert f"### Manual rotations due\n- {line}" in night.card()["description"]
        assert state_of(night.bao, LEAF).status == "manual-due"
        assert flight_of(night.bao, LEAF) is None and night.bao.data(LEAF) == {KEY: OLD}
        assert night.pve.ssh.calls == []

    def test_with_the_kind_off_it_says_nothing_of_it(self):
        night = self.night()
        assert night() == 0
        assert LEAF not in night.log() and night.pve.ssh.calls == []


class TestFromTheEntryToTheScreen:
    def store(self):
        """The packaged seed's leaves on the fake OpenBao without entries, this one missing."""
        store = seed_store()
        del store[LEAF]
        bao = fake_of(store)
        return FakeOpenBao(
            {p: {"data": leaf["data"], "meta": {}} for p, leaf in bao.leaves.items()}
        )

    def apply(self, bao):
        lines = []
        assert ann.run_apply(client(bao), SEED, True, lines.append) == 0
        return lines

    def screen(self, bao):
        rotations = listed(live_store(client(bao), runs=True), KINDS)
        return [r for r in rotations if r.plan.target.leaf == LEAF]

    def test_the_operator_s_entry_and_the_seed_s_apply_bring_the_plan_to_the_screen_as_due(self):
        bao = self.store()
        assert f"absent from the store, skipped: {LEAF}" in self.apply(bao)
        assert LEAF not in bao.leaves and self.screen(bao) == []
        bao.leaves[LEAF] = {"data": {KEY: OLD}, "meta": {}}  # as the operator enters it
        assert self.screen(bao) == []
        assert f"patched {LEAF}" in self.apply(bao)
        assert bao.data(LEAF) == {KEY: OLD}
        assert json.loads(bao.meta(LEAF)[f"rotation_{KEY}"])["kind"] == KIND
        (rotation,) = self.screen(bao)
        assert rotation.due_at is not None and rotation.due_at.year == 1  # never stamped: due
        assert (rotation.credential, rotation.type) == ("Linux password", KIND)
        assert not rotation.waits and ASK in ids(rotation.plan)
