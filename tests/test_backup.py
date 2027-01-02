"""The backup a run ends with: the OpenBao nodes' own job, counted only when a node uploaded, and
srviac's secrets.yaml rendered as it stands there and uploaded to its own scope, always under one
name and valid for 52 hours; each tried whatever became of the other, with the Ansible key the leaf
holds then and the management token the store holds then; what a part that failed says; and that no
secret is in a line, an error or a command."""

import os
import shlex
import subprocess
import urllib.error
from pathlib import Path

import pytest
import yaml
from answers import answering, garbled
from fake_backup_server import TOKEN as UPLOAD_TOKEN
from fake_backup_server import FakeBackupServer
from plans import client
from test_secretsfile import AGENT, FILE, SSH_KEY, VALUES, env_of, store

from secret_rotator import backup, exchange
from secret_rotator.ansiblekey import AnsibleKey
from secret_rotator.ansiblesteps import Ran
from secret_rotator.backup import MANAGEMENT, START, Backup
from secret_rotator.model import StepFailed
from secret_rotator.secretsfile import SecretsFileError
from secret_rotator.sshsteps import Ssh

MANAGEMENT_TOKEN = "SECRET-management-token"
OLD_KEY = "SECRET-the-key-the-container-started-with\n"
FOLLOWER = Ran(0, "openbao-backup: not the Raft leader; nothing to do\n")
LEADER = Ran(0, "openbao-backup: backup uploaded (snapshot 695293 bytes, bundle 719683 bytes)\n")
DOWN = Ran(255, "ssh: connect to host srvvault1 port 22: No route to host\n")
SECRETS = [
    *(v for data in VALUES.values() for v in data.values() if not v.startswith("ssh-")),
    "LITERAL-secret-id",
    AGENT,
    MANAGEMENT_TOKEN,
    UPLOAD_TOKEN,
    OLD_KEY,
]
BOTH = [
    "backup: the OpenBao snapshot is uploaded by srvvault2 (snapshot 695293 bytes, bundle 719683 "
    "bytes)",
    "backup: the rendered secrets.yaml is uploaded as "
    "srviac-secrets/20261005T043130Z_secrets.yaml.age",
]


class World:
    """The nodes, srvvault2 leading, and srviac with its file, over SSH; backup-server; the store.
    Each login is checked to be with the key the leaf holds."""

    def __init__(self, tmp_path):
        self.bao = store(**{MANAGEMENT[0].replace("/", "__"): {MANAGEMENT[1]: MANAGEMENT_TOKEN}})
        self.key = AnsibleKey(tmp_path / "id_ed25519_ansible", tmp_path / "copy")
        self.key.login.write_text(OLD_KEY)
        self.nodes = {"srvvault1": FOLLOWER, "srvvault2": LEADER, "srvvault3": FOLLOWER}
        self.file = FILE
        self.read_ends = Ran(0, "")
        self.server = FakeBackupServer(lambda: self.data(MANAGEMENT[0])[MANAGEMENT[1]])
        self.calls = []  # (host, remote)
        self.bound = 90
        self.lines = []

    def data(self, leaf):
        return self.bao.leaves[leaf]["data"]

    def logged_in(self, host, remote):
        assert self.key.login.read_text() == self.data("iac/ansible-ssh-key")["private"]
        self.calls.append((host, tuple(remote)))

    def run(self, host, remote, stdin):
        self.logged_in(host, remote)
        assert tuple(remote) == ("sudo", "-n", "sh", "-c", START) and stdin == ""
        return self.nodes[host]

    def read(self, host, remote):
        self.logged_in(host, remote)
        assert (host, tuple(remote)) == ("srviac", ("sudo", "-n", "cat", "/etc/iac/secrets.yaml"))
        return self.read_ends, self.file

    def backup(self, opener=None):
        return Backup(client(self.bao), self.key, ssh=self, opener=opener or self.server)

    def take(self, opener=None):
        """What failed; its lines are checked to hold no secret."""
        self.lines = []
        failed = self.backup(opener).take(self.lines.append)
        said = "\n".join([*self.lines, *failed])
        assert not [secret for secret in SECRETS if secret.strip() in said]
        assert not [secret for secret in SECRETS if secret.strip() in repr(self.calls)]
        assert [f"backup: {part}" for part in failed] == [x for x in self.lines if "not" in x]
        return failed


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


class TestBothParts:
    def test_each_is_a_line(self, world):
        assert world.take() == []
        assert world.lines == BOTH

    def test_neither_waits_on_the_other_s_success(self, world):
        world.nodes["srvvault2"] = FOLLOWER
        world.server.broken["POST"] = 500
        assert len(world.take()) == 2
        world.server.broken.clear()
        (snapshot,) = world.take()
        assert snapshot.startswith("the OpenBao snapshot is not uploaded: ")
        assert world.lines[1] == BOTH[1]
        world.nodes["srvvault2"] = LEADER
        world.server.broken["POST"] = 500
        (secrets,) = world.take()
        assert secrets.startswith("the rendered secrets.yaml is not uploaded: ")
        assert world.lines[0] == BOTH[0]

    def test_the_login_is_with_the_key_the_leaf_holds_also_after_a_rotation(self, world):
        """The UI's container outlives a rotation; the world checks each login."""
        taking = world.backup()
        assert taking.take(world.lines.append) == []
        world.data("iac/ansible-ssh-key")["private"] = "SECRET-a-newer-key\n"
        assert taking.take(world.lines.append) == []
        assert world.key.login.read_text() == "SECRET-a-newer-key\n"

    def test_a_store_that_does_not_answer_fails_both_and_ends_there(self, world):
        world.bao.broken["kv/data/iac/ansible-ssh-key"] = TimeoutError("timed out")
        why = (
            "is not uploaded: GET kv/data/iac/ansible-ssh-key: transport error: "
            "TimeoutError('timed out')"
        )
        assert world.take() == [
            f"the OpenBao snapshot {why}",
            f"the rendered secrets.yaml {why}",
        ]
        assert world.calls == [] and world.server.requests == []

    def test_an_error_that_is_not_the_rotator_s_own_is_named_and_not_quoted(self, world):
        def run(host, remote, stdin):
            raise ValueError("SECRET-in-the-words-of-a-library")

        world.run = run
        assert world.take() == ["the OpenBao snapshot is not uploaded: ValueError"]


class TestTheSnapshot:
    def asked(self, world):
        return [host for host, remote in world.calls if START in remote]

    def test_the_nodes_are_started_in_turn_until_one_has_uploaded(self, world):
        world.take()
        assert self.asked(world) == ["srvvault1", "srvvault2"]

    def test_a_follower_that_is_down_or_fails_fails_nothing(self, world):
        world.nodes["srvvault1"] = DOWN
        assert world.take() == []
        world.nodes["srvvault1"] = Ran(None, "")
        assert world.take() == []
        assert world.lines == [BOTH[0], BOTH[1].replace("43130Z", "43131Z")]

    def test_three_clean_exits_without_an_upload_are_no_snapshot(self, world):
        world.nodes["srvvault2"] = FOLLOWER
        idle = "not the Raft leader; nothing to do"
        assert world.take() == [
            f"the OpenBao snapshot is not uploaded: no node did: srvvault1 ({idle}), srvvault2 "
            f"({idle}), srvvault3 ({idle})"
        ]

    def test_each_node_says_what_became_of_it(self, world):
        world.nodes = {
            "srvvault1": DOWN,
            "srvvault2": Ran(
                1,
                "Job for openbao-backup.service failed because the control process exited with "
                "error code.\n"
                "openbao-backup: POST auth/approle/login failed: HTTP 400: invalid secret id\n",
            ),
            "srvvault3": Ran(None, ""),
        }
        assert world.take() == [
            "the OpenBao snapshot is not uploaded: no node did: srvvault1 (exited 255: ssh: "
            "connect to host srvvault1 port 22: No route to host), srvvault2 (exited 1: "
            "openbao-backup: POST auth/approle/login failed: HTTP 400: invalid secret id), "
            "srvvault3 (did not finish within 90 s)"
        ]

    def test_a_node_that_logged_nothing_did_not_upload(self, world):
        world.nodes = dict.fromkeys(world.nodes, Ran(0, ""))
        (failed,) = world.take()
        assert "srvvault2 (it logged nothing)" in failed

    def test_an_upload_the_job_then_failed_on_is_none(self, world):
        world.nodes["srvvault2"] = Ran(1, LEADER.output)
        (failed,) = world.take()
        assert "srvvault2 (exited 1: openbao-backup: backup uploaded" in failed


class TestTheJob:
    """START under the node's shell, with a systemctl and a journalctl that play a oneshot unit on
    files: its invocation changes with each start, but for one that joins a run under way. `lost`:
    systemd executes itself again while the start waits, as on srvvault1 on 2027-01-02: systemctl
    exits 1, systemd answers nobody at first, and the run goes on to its end."""

    SYSTEMCTL = """\
#!/bin/sh
cd "$UNIT" && echo "$1" >> calls
case "$1" in
  show)
    if [ -e deaf ]; then
      rm deaf; echo "Failed to get properties: Transport endpoint is not connected" >&2; exit 1
    fi
    case "$3" in
      InvocationID) cat invocation ;;
      Result) cat result ;;
      ActiveState)
        [ -e lost ] || { echo inactive; exit; }
        echo activating
        echo . >> lost
        if [ "$(wc -l < lost)" -ge 3 ]; then
          rm lost; cat job > "log-$(cat invocation)"; cat ends > result
        fi ;;
    esac ;;
  start)
    [ -e refused ] && { echo "Failed to start $2: Access denied" >&2; exit 4; }
    if [ -e running ]; then
      rm running
    else
      n=$(($(cat count) + 1)); echo "$n" > count; echo "id-$n" > invocation
      if [ -e lost ]; then
        touch deaf "log-id-$n"; echo success > result
        echo "Failed to wait for response: Connection reset by peer" >&2; exit 1
      fi
      cat job > "log-id-$n"; cat ends > result
    fi
    [ "$(cat ends)" = success ] ;;
esac
"""
    JOURNALCTL = """\
#!/bin/sh
cd "$UNIT" && for last; do :; done
case "$last" in _SYSTEMD_INVOCATION_ID=*) cat "log-${last#*=}" ;; esac
"""

    def started(self, tmp_path, *marks, job=LEADER.output, ends="success"):
        """Its exit code, what it printed, both streams as one, and how often it started the unit.
        marks: the states above that hold when it begins."""
        unit, commands = tmp_path / "unit", tmp_path / "bin"
        unit.mkdir()
        commands.mkdir()
        for name, text in (
            ("systemctl", self.SYSTEMCTL),
            ("journalctl", self.JOURNALCTL),
            ("sleep", "#!/bin/sh\n"),
        ):
            (commands / name).write_text(text)
            (commands / name).chmod(0o755)
        files = {
            "invocation": "id-7\n",
            "count": "7",
            "result": "success\n",
            "ends": f"{ends}\n",
            "job": job,
            "log-id-7": "openbao-backup: backup uploaded (old)\n",
        }
        for name, text in files.items():
            (unit / name).write_text(text)
        for mark in marks:
            (unit / mark).touch()
        env = {"PATH": f"{commands}:{os.environ['PATH']}", "UNIT": str(unit)}
        ran = subprocess.run(
            ["sh", "-c", START],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
        return ran.returncode, ran.stdout, (unit / "calls").read_text().split().count("start")

    def test_it_prints_what_its_own_run_logged(self, tmp_path):
        assert self.started(tmp_path) == (0, LEADER.output, 1)

    def test_a_run_it_joined_may_miss_the_last_write_so_it_starts_another(self, tmp_path):
        assert self.started(tmp_path, "running") == (0, LEADER.output, 2)

    def test_it_fails_as_the_job_did(self, tmp_path):
        job = "openbao-backup: GET sys/leader failed: no HTTP response (curl exit 7)\n"
        assert self.started(tmp_path, job=job, ends="exit-code") == (1, job, 1)

    LOST = "Failed to wait for response: Connection reset by peer\n"

    def test_a_wait_that_systemd_dropped_goes_on_to_the_end_of_the_run(self, tmp_path):
        assert self.started(tmp_path, "lost") == (0, self.LOST + LEADER.output, 1)

    def test_a_run_that_fails_after_its_wait_was_dropped_has_failed(self, tmp_path):
        job = "openbao-backup: POST https://backup-server.home/upload failed: HTTP 500\n"
        assert self.started(tmp_path, "lost", job=job, ends="exit-code") == (1, self.LOST + job, 1)

    def test_systemd_is_asked_again_while_it_does_not_answer(self, tmp_path):
        assert self.started(tmp_path, "deaf") == (0, LEADER.output, 1)

    def test_an_earlier_run_s_success_is_not_that_of_a_start_that_was_refused(self, tmp_path):
        code, _, starts = self.started(tmp_path, "refused")
        assert (code, starts) == (4, 2)


class TestTheSecretsFile:
    def test_what_is_uploaded_reads_as_srviac_s_file_resolved(self, world):
        world.take()
        ((_, valid_for, body),) = world.server.uploads
        assert valid_for == "52h"
        assert env_of(body)["TF_VAR_proxmox_password"] == VALUES["iac/proxmox"]["password"]
        assert yaml.safe_load(body)["files"][0]["content"] == SSH_KEY
        assert world.server.requests == [
            ("GET", "/credentials/srviac-secrets"),
            ("POST", "/upload?filename=secrets.yaml&valid_for=52h"),
        ]

    def test_the_file_and_the_store_are_read_anew_each_time(self, world):
        """srviac's file may have been replaced since the container started, and a night can have
        renewed the management token."""
        taking = world.backup()
        taking.take(world.lines.append)
        world.file = FILE.replace("LITERAL-secret-id", "LITERAL-pasted-since")
        world.data("iac/proxmox")["password"] = "SECRET-rotated-since"
        world.data(MANAGEMENT[0])[MANAGEMENT[1]] = "SECRET-renewed-since"
        assert taking.take(world.lines.append) == []
        env = env_of(world.server.uploads[-1][2])
        assert env["OPENBAO_SECRET_ID"] == "LITERAL-pasted-since"
        assert env["TF_VAR_proxmox_password"] == "SECRET-rotated-since"

    @pytest.mark.parametrize(
        ("change", "why"),
        [
            (
                lambda w: w.bao.leaves.pop("iac/proxmox"),
                "/etc/iac/secrets.yaml, line 14: iac/proxmox has no current version",
            ),
            (
                lambda w: setattr(w, "file", "env:\n  - {name: GIT_API_TOKEN, value: SECRET-x}\n"),
                "/etc/iac/secrets.yaml has no !bao reference: it is a cold boot's, still in place "
                "of the file with the references",
            ),
            (
                lambda w: setattr(w, "read_ends", Ran(255, "ssh: connection reset\n")),
                "/etc/iac/secrets.yaml cannot be read on srviac: exited 255: ssh: connection reset",
            ),
            (
                lambda w: setattr(w, "read_ends", Ran(None, "")),
                "/etc/iac/secrets.yaml cannot be read on srviac: did not finish within 90 s",
            ),
        ],
    )
    def test_a_file_that_is_not_whole_never_goes_up(self, world, change, why):
        change(world)
        assert world.take() == [f"the rendered secrets.yaml is not uploaded: {why}"]
        assert world.server.requests == []

    def test_a_scope_terraform_has_not_made(self, world):
        world.server.scopes.clear()
        assert world.take() == [
            "the rendered secrets.yaml is not uploaded: GET /credentials/srviac-secrets on "
            "backup-server: HTTP 404: No credential for scope srviac-secrets."
        ]

    def test_an_upload_backup_server_does_not_take_or_answer(self, world):
        said = "the rendered secrets.yaml is not uploaded: POST /upload on backup-server: "
        world.server.broken["POST"] = 500
        assert world.take() == [f"{said}HTTP 500"]
        world.server.broken["POST"] = TimeoutError("The read operation timed out")
        assert world.take() == [
            f"{said}transport error: TimeoutError('The read operation timed out')"
        ]
        world.server.broken["POST"] = urllib.error.URLError("no route to host")
        assert world.take() == [f"{said}transport error: no route to host"]
        world.server.broken.clear()
        assert world.take(garbled(world.server, "POST", "/upload")) == [
            f"{said}HTTP 200, not a JSON answer"
        ]

    def test_a_credential_without_its_token_is_named_and_not_quoted(self, world):
        assert world.take(answering(200, b'{"scope": "srviac-secrets"}')) == [
            "the rendered secrets.yaml is not uploaded: KeyError"
        ]


class TestTheBounds:
    def test_every_call_gives_up_within_a_few_minutes(self, world, monkeypatch):
        opened = []
        monkeypatch.setattr(
            exchange.urllib.request, "urlopen", lambda req, **kwargs: opened.append(kwargs)
        )
        real = Backup(client(world.bao), world.key)
        real.open(None)
        assert opened[0]["timeout"] == backup.UPLOAD_BOUND <= 180
        assert real.ssh.bound == backup.SSH_BOUND <= 120


class TestRead:
    """Ssh.read, over a stand-in for ssh: the stdout apart, and out of every error."""

    def ssh(self, tmp_path, script, **kwargs):
        known_hosts = tmp_path / "homelab"
        known_hosts.write_text("@cert-authority * ssh-ed25519 AAAA\n")
        return Ssh(known_hosts, ("sh", "-c", script), **kwargs)

    def test_the_stdout_is_what_the_host_printed_and_the_stderr_is_how_it_ended(self, tmp_path):
        ssh = self.ssh(tmp_path, "echo 'sudo: a warning' >&2; printf 'a: é\\n  b\\n'")
        assert ssh.read("srviac", ("cat",)) == (Ran(0, "sudo: a warning\n"), "a: é\n  b\n")
        ssh = self.ssh(tmp_path, "echo SECRET; echo 'lost the host' >&2; exit 255")
        assert ssh.read("srviac", ("cat",)) == (Ran(255, "lost the host\n"), "SECRET\n")

    def test_a_host_that_does_not_answer_is_given_up_at_the_bound(self, tmp_path):
        ssh = self.ssh(tmp_path, "echo SECRET; exec sleep 30", bound=1)
        assert ssh.read("srviac", ("cat",)) == (Ran(None, ""), "")

    def test_the_command_reaches_the_host_s_shell_as_one(self, tmp_path):
        """As fake_ssh splits it, which is how a login shell does."""
        words = Ssh(Path("homelab")).argv("srvvault1", ("sudo", "-n", "sh", "-c", START))
        at = words.index("srvvault1")
        assert shlex.split(" ".join(words[at + 1 :])) == ["sudo", "-n", "sh", "-c", START]


class TestRendered:
    def test_it_is_what_the_backup_uploads_and_uploads_nothing(self, world):
        world.take()
        assert world.backup().rendered().encode() == world.server.uploads[0][2]
        assert len(world.server.uploads) == 1

    def test_it_raises_what_keeps_it_from_it(self, world):
        world.read_ends = Ran(1, "cat: /etc/iac/secrets.yaml: No such file or directory\n")
        with pytest.raises(SecretsFileError, match="exited 1: cat: .*No such file or directory"):
            world.backup().rendered()

        def unreached(host, remote):
            raise StepFailed("there is no homelab SSH host CA file at x")

        world.read = unreached
        with pytest.raises(StepFailed):
            world.backup().rendered()
