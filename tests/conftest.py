"""No test reaches a live host: the dev environment's iac container holds the Ansible SSH key and
the homelab host CA, so the real ssh of an Ssh a test leaves unfaked logs in to the PVE cluster
(Pve's default). A test plays ssh with fake_ssh.py or an in-process fake, or reads options back
with `ssh -G`, which connects nowhere. Nor does one read the Ansible checkout's inventory, which
that environment has and a build has not: the default one is inventory.yml here. Nor does one write
that Ansible SSH key's file, which the backup of a run brings in line with its store's leaf: a test
through cli.main has the real one. Nor does one wait for a system that is gone: the patience with it
is paced by a clock that only its own pauses move."""

import subprocess
from pathlib import Path

import pytest

from secret_rotator import ansiblekey, inventory, patience

REAL_RUN = subprocess.run
REAL_REPLACE = ansiblekey.replace


def guarded(argv, *args, **kwargs):
    if argv and argv[0] == "ssh" and "-G" not in argv:
        raise AssertionError(f"a test ran the real ssh: {' '.join(argv)}")
    return REAL_RUN(argv, *args, **kwargs)


@pytest.fixture(autouse=True)
def no_live_ssh(monkeypatch):
    monkeypatch.setattr(subprocess, "run", guarded)


@pytest.fixture(autouse=True)
def no_live_inventory(monkeypatch):
    monkeypatch.setattr(inventory, "INVENTORY", Path(__file__).with_name("inventory.yml"))


@pytest.fixture(autouse=True)
def no_live_ansible_key(monkeypatch):
    def guarded_replace(path, content):
        if path == Path(ansiblekey.IDENTITY).expanduser():
            raise AssertionError(f"a test wrote {path}")
        REAL_REPLACE(path, content)

    monkeypatch.setattr(ansiblekey, "replace", guarded_replace)


class Gone:
    """The clock of the patience with a system that is gone, and the lines it says."""

    def __init__(self):
        self.now = 1000.0
        self.said = []

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def gone(monkeypatch):
    gone = Gone()
    monkeypatch.setattr(patience, "clock", lambda: gone.now)
    monkeypatch.setattr(patience, "sleep", gone.sleep)
    monkeypatch.setattr(patience, "say", gone.said.append)
    return gone
