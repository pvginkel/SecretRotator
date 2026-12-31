"""Ansible's prd inventory as the rotator reads it (inventory): a group's hosts are its own and
those of its children, wherever the file defines them, sorted; the PVE cluster's nodes are the group
proxmox, which must have a host; the file is read anew each time; and what it cannot be read for, or
a group it lacks, is named with the file."""

from pathlib import Path

import pytest

from secret_rotator import inventory
from secret_rotator.ansiblesteps import ANSIBLE_DIR
from secret_rotator.inventory import (
    ALWAYS_UP,
    INVENTORY,
    MAY_BE_OFF,
    PROXMOX,
    InventoryError,
    read,
)

TEXT = """\
all:
  children:
    proxmox:
      hosts:
        pve1:
        pve:
    k8s_prd:
      hosts:
        srvk8s1:
    unused:
      hosts:
        srvceph1:
    ansible_key:
      children:
        ansible_key_always_up:
          hosts:
            srviac:
          children:
            proxmox:
            k8s:
        ansible_key_may_be_off:
          hosts:
            srvk8sdev:
    k8s:
      children:
        k8s_prd:
"""


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "hosts.yml"
    path.write_text(TEXT)
    return path


def refused(path):
    with pytest.raises(InventoryError) as e:
        read(path).nodes()
    return str(e.value)


def test_by_default_it_is_the_prd_inventory_of_the_checkout_playbooks_run_from():
    assert INVENTORY == ANSIBLE_DIR / "inventories" / "prd" / "hosts.yml"


def test_the_suite_reads_an_inventory_of_its_own_by_default():
    assert read().path == inventory.INVENTORY == Path(__file__).with_name("inventory.yml")


def test_a_group_s_hosts_are_its_own_and_its_children_s_children_s_sorted(path):
    found = read(path)
    assert found.hosts(ALWAYS_UP) == ("pve", "pve1", "srviac", "srvk8s1")
    assert found.hosts(MAY_BE_OFF) == ("srvk8sdev",)
    assert found.hosts(PROXMOX) == found.nodes() == ("pve", "pve1")


def test_a_group_named_in_two_places_has_the_hosts_of_both(path):
    path.write_text(
        TEXT + "    proxmox_new:\n      children:\n        proxmox: {hosts: {pve9: }}\n"
    )
    assert read(path).nodes() == ("pve", "pve1", "pve9")


def test_a_group_without_hosts_has_none(path):
    path.write_text("all: {children: {ansible_key_may_be_off: }}\n")
    assert read(path).hosts(MAY_BE_OFF) == ()


def test_an_edit_is_in_the_next_reading(path):
    assert read(path).nodes() == ("pve", "pve1")
    path.write_text(TEXT.replace("        pve1:\n", "        pve2:\n"))
    assert read(path).nodes() == ("pve", "pve2")


def test_a_group_it_does_not_have_is_named(path):
    with pytest.raises(InventoryError) as e:
        read(path).hosts("ceph_prd")
    assert str(e.value) == f"the Ansible inventory {path} has no group ceph_prd"


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("all: {children: {k8s: }}\n", "has no group proxmox"),
        ("all: {children: {proxmox: }}\n", "has no host in proxmox"),
    ],
)
def test_without_a_pve_node_it_gives_no_nodes(path, text, why):
    path.write_text(text)
    assert refused(path) == f"the Ansible inventory {path} {why}"


@pytest.mark.parametrize(
    ("text", "why"),
    [("{}\n", "it has no group all"), ("all: []\n", "group all is not a mapping")],
)
def test_one_of_another_shape_is_refused(path, text, why):
    path.write_text(text)
    assert refused(path) == f"the Ansible inventory {path}: {why}"


def test_one_that_is_no_yaml_is_refused(path):
    path.write_text("all: [unclosed\n")
    assert refused(path).startswith(f"the Ansible inventory {path} is no YAML: ")


def test_one_that_is_not_there_is_refused(path):
    path.unlink()
    assert refused(path) == (
        f"the Ansible inventory {path} cannot be read: No such file or directory"
    )
