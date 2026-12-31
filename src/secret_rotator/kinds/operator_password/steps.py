"""The operator-password kind's own steps (design §4.2: custom steps are the plugin's):
operator_password.held and operator_password.reach, the checks before the plan asks for the new
password, and operator_password.set_in_vm, the account's password on a VM that may be off, set
through its PVE node's guest agent, since such a VM's SSH host certificate lapses while it is off
(vmsteps)."""

import json
from collections.abc import Sequence

from secret_rotator.ansiblesteps import redact
from secret_rotator.contract import MARKER_VALUE
from secret_rotator.model import Context, Step, StepFailed
from secret_rotator.sshsteps import SetPassword, unfit
from secret_rotator.vmsteps import Pve


class Held(Step):
    """Checks that the leaf's key holds a password a rollback can set back: the hosts' present one,
    which only the operator can have entered. It cannot tell whether the hosts take it."""

    type = "operator_password.held"

    def __init__(self, leaf: str, key: str, user: str):
        super().__init__(self.type, f"check that {leaf} holds the present password")
        self.leaf = leaf
        self.key = key
        self.user = user

    def run(self, ctx: Context) -> str:
        if why := self._missing(ctx):
            raise StepFailed(
                f"{why}. Enter {self.user}'s present password there first: a failed renewal sets "
                f"it back on the hosts it changed"
            )
        return "a failed renewal can set it back"

    def _missing(self, ctx: Context) -> str | None:
        """Why the key holds no password to set back; None when it does."""
        version = ctx.bao.read(self.leaf)
        if version is None:
            return f"there is no leaf {self.leaf}, or its current version is deleted"
        held = version.data.get(self.key)
        if not held:
            return f"{self.leaf} holds no {self.key}"
        if held.startswith(MARKER_VALUE):
            return f"{self.leaf}#{self.key} holds the marker text, not a password"
        if why := unfit(held):
            return f"what {self.leaf}#{self.key} holds {why}, which chpasswd refuses"
        return None


class Reach(Step):
    """Reaches each host as the set of its password does (SetPassword.reach), before the plan asks
    for the new one: a host that does not answer, or refuses the login or the sudo, fails it, and so
    does a VM the PVE cluster does not list, which vm.start passes over. Every host is tried, and
    the failure names each that failed."""

    type = "operator_password.reach"
    logs_in = True

    def __init__(self, sets: Sequence[SetPassword]):
        super().__init__(self.type, f"check that the {len(sets)} hosts let the rotator in")
        self.sets = tuple(sets)
        self.vms = tuple(vm for step in sets for vm in step.vms)

    def run(self, ctx: Context) -> str:
        failed = []
        for step in self.sets:
            ctx.progress(step.host)
            try:
                step.reach()
            except StepFailed as e:
                failed.append(e)
        if failed:
            raise StepFailed(
                "; ".join(e.error for e in failed),
                "\n\n".join(f"{e.error}\n{e.technical}".strip() for e in failed),
            )
        return f"{len(self.sets)} hosts let it in"


class SetInVm(SetPassword):
    """The set in a VM that may be off, by chpasswd run as root by the VM's guest agent. What keeps
    it from the VM, so that the set did not land: the PVE cluster, which has to list it, or its
    node, the login or the sudo there, or the guest agent."""

    type = "operator_password.set_in_vm"

    def __init__(self, pve: Pve, vm: str, user: str, leaf: str, key: str):
        super().__init__(vm, user, leaf, key)
        self.pve = pve
        self.vms = (vm,)

    def reach(self) -> None:
        self._exec("true", "", "")

    def _chpasswd(self, stdin: str, password: str) -> None:
        self._exec("chpasswd", stdin, password)

    def _exec(self, command: str, stdin: str, password: str) -> None:
        guest = self.pve.find(self.host)
        if guest is None:
            raise StepFailed(f"{self.host} does not exist: the PVE cluster does not list it")
        # As chpasswd would print it, and as qm would, in a JSON string.
        forms = {"plain": password, "json": json.dumps(password, ensure_ascii=False)[1:-1]}
        what = f"{command} in {self.host}"
        self.pve.guest_exec(guest, (command,), stdin, what, lambda text: redact(text, forms))
