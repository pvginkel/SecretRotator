"""The pve-root-password kind (design §6, §4.6): a new PVE root@pam password, which is the Linux
root password of each node Ansible's prd inventory names (inventory). The tool generates it and sets
it as root's on every node, one ssh.set_password each, before it writes it to the leaf and its
copies and activates; last, the operator stores it in RoboForm (052 D3). A rollback sets the
password the leaf held before back on every node."""

from collections.abc import Mapping, Sequence
from pathlib import Path

from secret_rotator.inventory import read
from secret_rotator.model import Step, value_name
from secret_rotator.plan import PlanContext, PlanError, Target, tool_part

USER = "root"
STORE = "Store it in RoboForm (PVE root@pam)"


def named(nodes: Sequence[str]) -> str:
    """The nodes in words: `pve, pve1 and pve2`."""
    *most, last = nodes
    return f"{', '.join(most)} and {last}" if most else last


class PveRootPassword:
    name = "pve-root-password"
    per_key = False

    def __init__(self, inventory: Path | None = None):
        self.inventory = inventory  # the Ansible inventory that names the nodes

    def nodes(self) -> tuple[str, ...]:
        return read(self.inventory).nodes()

    def args_problems(self, args: Mapping) -> list[str]:
        return [f"{k}: pve-root-password takes no args" for k in args]

    def ask(self, leaf: Target) -> str:
        return "; ".join(["store the new password in RoboForm", *leaf.confirms])

    def credential(self, leaf: Target) -> str:
        return "PVE root@pam password"

    def description(self, leaf: Target) -> str:
        confirm = " You confirm what only you can do." if leaf.confirms else ""
        return (
            f"The tool generates a new root@pam password, sets it as root's on the PVE nodes "
            f"{named(self.nodes())} over SSH and {tool_part(leaf)}. You store it in "
            f"RoboForm.{confirm}"
        )

    def plan(self, leaf: Target, ctx: PlanContext) -> list[Step]:
        if len(leaf.keys) != 1:
            raise PlanError(
                f"{leaf.leaf}: a pve-root-password plan rotates one key, not {len(leaf.keys)}"
            )
        key = leaf.keys[0]
        nodes = self.nodes()
        return [
            *ctx.steps.generate(key),
            *ctx.steps.set_password(key, USER, nodes),
            *ctx.steps.write(),
            *ctx.steps.activate(),
            *ctx.steps.show(
                value_name(key),
                STORE,
                f"The new root@pam password of the PVE nodes {named(nodes)}: replace the one "
                f"RoboForm holds for PVE root@pam with it.",
            ),
        ]
