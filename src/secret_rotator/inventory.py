"""Ansible's prd inventory, the one place that names the hosts the rotator reaches by group: the
PVE cluster's nodes, the hosts that hold the Ansible SSH key by how they are reached (Ansible
slice 060's ruling D2), which the rotation playbook plays too, and the hosts the operator's own
Linux account is on. It is read anew for each plan and each lookup of a VM, so a host added to a
group is in the next one. Where a VM runs is never read here (Ansible slice 060's ruling A1). A plan
that goes by a group it does not have is refused (plan.build)."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml

from secret_rotator.ansiblesteps import ANSIBLE_DIR

INVENTORY = ANSIBLE_DIR / "inventories" / "prd" / "hosts.yml"
PROXMOX = "proxmox"  # the PVE cluster's nodes
ALWAYS_UP = "ansible_key_always_up"  # hold the key, reached over SSH
# Hold the key too: the VMs that may be off, reached through their PVE node's guest agent.
MAY_BE_OFF = "ansible_key_may_be_off"
# Have the operator's own Linux account, whose password operator-password sets on each.
OPERATOR_PASSWORD = "operator_password"


class InventoryError(Exception):
    pass


@dataclass(frozen=True)
class Inventory:
    path: Path
    groups: Mapping[str, tuple[set[str], set[str]]]  # each group's own hosts and its children

    def hosts(self, group: str) -> tuple[str, ...]:
        """The group's hosts and those of its children, theirs included, sorted."""
        if group not in self.groups:
            raise InventoryError(f"the Ansible inventory {self.path} has no group {group}")
        found: set[str] = set()
        seen: set[str] = set()
        todo = [group]
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            hosts, children = self.groups[name]
            found |= hosts
            todo += children
        return tuple(sorted(found))

    def nodes(self) -> tuple[str, ...]:
        """The PVE cluster's nodes, at least one: a password set on none would open nothing."""
        nodes = self.hosts(PROXMOX)
        if not nodes:
            raise InventoryError(f"the Ansible inventory {self.path} has no host in {PROXMOX}")
        return nodes


def read(path: Path | None = None) -> Inventory:
    """The inventory at the path, by default Ansible's. Raises InventoryError naming what is
    wrong, as the Inventory does for a group it does not have."""
    path = path or INVENTORY
    try:
        tree = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise InventoryError(f"the Ansible inventory {path} cannot be read: {e.strerror}") from None
    except yaml.YAMLError as e:
        raise InventoryError(f"the Ansible inventory {path} is no YAML: {e}") from None
    try:
        return Inventory(path, _groups(tree))
    except InventoryError as e:
        raise InventoryError(f"the Ansible inventory {path}: {e}") from None


def _groups(tree: object) -> dict[str, tuple[set[str], set[str]]]:
    """Each group of a YAML inventory under all: its own hosts and its children, every place that
    names it merged."""
    groups: dict[str, tuple[set[str], set[str]]] = {}

    def walk(name: str, node: object) -> None:
        hosts, children = groups.setdefault(name, (set(), set()))
        if node is None:
            return
        if not isinstance(node, Mapping):
            raise InventoryError(f"group {name} is not a mapping")
        hosts.update(node.get("hosts") or {})
        for child, sub in (node.get("children") or {}).items():
            children.add(child)
            walk(child, sub)

    if not isinstance(tree, Mapping) or "all" not in tree:
        raise InventoryError("it has no group all")
    walk("all", tree["all"])
    return groups
