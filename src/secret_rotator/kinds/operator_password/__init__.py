"""The operator-password kind (design §6): the password of the operator's own Linux account, for
sudo and the console of every host in a group of Ansible's prd inventory (inventory). The operator
chooses it and types it. Before the first renewal they enter the present one in the leaf by hand, in
OpenBao's web interface: a rollback sets back what the leaf held on each host the plan changed.

Before it asks for anything the plan checks that the leaf holds a password that can be set back and
that every host lets the rotator in, the VMs that may be off started first (vmsteps). It then sets
the password on each host, those VMs through their PVE node's guest agent and the others over SSH,
and writes the leaf last. The VMs come first among the hosts, so a rollback reaches them last: one
that does not come up then keeps no other host from its old password."""

from collections.abc import Mapping
from pathlib import Path

from secret_rotator.inventory import MAY_BE_OFF, OPERATOR_PASSWORD, InventoryError, read
from secret_rotator.kinds.operator_password.steps import Held, Reach, SetInVm
from secret_rotator.model import Step
from secret_rotator.plan import PlanContext, Target, tool_part

USER = "pvginkel"


class OperatorPassword:
    name = "operator-password"
    per_key = False

    def __init__(self, inventory: Path | None = None):
        self.inventory = inventory  # the Ansible inventory that names the hosts

    def hosts(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """The account's hosts, at least one, since a password set on none must not reach the leaf;
        and the VMs among them that may be off."""
        found = read(self.inventory)
        hosts = found.hosts(OPERATOR_PASSWORD)
        if not hosts:
            raise InventoryError(
                f"the Ansible inventory {found.path} has no host in {OPERATOR_PASSWORD}"
            )
        may_be_off = found.hosts(MAY_BE_OFF)
        return hosts, tuple(host for host in hosts if host in may_be_off)

    def args_problems(self, args: Mapping) -> list[str]:
        return [f"{k}: operator-password takes no args" for k in args]

    def ask(self, leaf: Target) -> str:
        return "; ".join(["type the new password", *leaf.confirms])

    def credential(self, leaf: Target) -> str:
        return "Linux password"

    def description(self, leaf: Target) -> str:
        hosts, vms = self.hosts()
        confirm = " You confirm what only you can do." if leaf.confirms else ""
        off = (
            f" {' or '.join(vms)} is started for it when it is off, and shut down again after."
            if vms
            else ""
        )
        return (
            f"You choose a new password for your Linux account {USER} and type it, and put it in "
            f"RoboForm. The tool sets it on the account's {len(hosts)} hosts and {tool_part(leaf)}."
            f"{off}{confirm}"
        )

    def plan(self, leaf: Target, ctx: PlanContext) -> list[Step]:
        (key,) = leaf.keys
        hosts, vms = self.hosts()
        sets = [
            *(SetInVm(ctx.steps.pve, vm, USER, leaf.leaf, key) for vm in vms),
            *ctx.steps.set_password(key, USER, [host for host in hosts if host not in vms]),
        ]
        return [
            Held(leaf.leaf, key, USER),
            Reach(sets),
            *ctx.steps.credential(
                f"Choose a new password for your Linux account {USER} and enter it",
                f"The password {USER} takes sudo with, and logs in with on a console, on all "
                f"{len(hosts)} hosts: {', '.join(hosts)}. Put it in RoboForm too: it is your way "
                f"in when OpenBao is down.",
            ),
            *sets,
            *ctx.steps.write(),
            *ctx.steps.activate(),
        ]
