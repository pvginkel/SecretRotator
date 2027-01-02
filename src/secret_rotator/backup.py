"""The backup every rotator run ends with, so that a restore loses no rotation and a cold boot is
one decrypt (design §4.5). It has two parts, and neither waits on the other's success. The snapshot:
the OpenBao nodes' own backup job, started on each until one has uploaded. The rendered
secrets.yaml: srviac's file with every reference resolved (secretsfile), uploaded to backup-server,
which encrypts it as it arrives and keeps it in a scope of its own.

A part that fails is a line of the run and is told (Night, Session); it changes nothing else, and
the next run takes both parts again. No plain text, and neither of backup-server's tokens, reaches a
disk, a command line, an output or an error."""

import urllib.parse
from collections.abc import Callable
from pathlib import Path

from secret_rotator import exchange, secretsfile
from secret_rotator.ansiblekey import AnsibleKey
from secret_rotator.inventory import read
from secret_rotator.openbao import OpenBao
from secret_rotator.sshsteps import Ssh
from secret_rotator.vmsteps import said

SNAPSHOT = "the OpenBao snapshot"
SECRETS = "the rendered secrets.yaml"

OPENBAO = "openbao"  # the inventory's group of the OpenBao nodes
# What the job's script logs (Ansible ansible/roles/openbao/templates/openbao-backup.sh.j2): the
# last line of a node that uploaded begins so. A follower exits 0 and uploads nothing.
LOG = "openbao-backup: "
UPLOADED = "backup uploaded "
# Starts the job, waits for its end, and prints what that run of it logged. A start while the job
# runs joins the run under way, whose snapshot may miss what was written last: its invocation is the
# one from before, and the job is started again.
# systemd executes itself again when the node's nightly upgrade replaces a library it uses. That
# ends `systemctl start` with an error while the job runs on, and for a moment systemd answers
# nobody. So the unit is asked until its run has ended, and how that run ended is the exit code.
START = """\
unit=openbao-backup.service
ask() {
  for _ in 1 2 3 4 5; do
    systemctl show --property "$1" --value "$unit" 2>/dev/null && return
    sleep 1
  done
}
start() {
  systemctl start "$unit"; code=$?
  while [ "$(ask ActiveState)" = activating ]; do sleep 1; done
}
before=$(ask InvocationID)
start
if [ "$(ask InvocationID)" = "$before" ]; then start; fi
run=$(ask InvocationID)
if [ "$run" != "$before" ] && [ "$(ask Result)" = success ]; then code=0; fi
journalctl --sync
journalctl --no-pager --output cat "_SYSTEMD_INVOCATION_ID=$run"
exit "$code"
"""
SSH_BOUND = 90  # seconds: a call to a host; the job took 32 s at most

ADDR = "https://backup-server.home"
SCOPE = "srviac-secrets"  # Ansible terraform/prd/openbao.tf
FILENAME = "secrets.yaml"  # always this one: backup-server watches a scope's file name for overdue
VALID_FOR = "52h"  # one missed night is quiet and two are not, as for every nightly backup
# backup-server's management token. `random` renews it, so it is read when it is needed.
MANAGEMENT = ("eso/prd/storage/prd/backup-server", "management_token")
UPLOAD_BOUND = 120  # seconds: backup-server answers an upload once Drive has it


class BackupError(Exception):
    """Why a part is not backed up, in one sentence."""


class BackupServerError(exchange.RequestFailed):
    """A request backup-server did not take, or did not answer."""


class Backup:
    def __init__(
        self,
        bao: OpenBao,
        ansible_key: AnsibleKey,
        *,
        ssh: Ssh | None = None,
        inventory: Path | None = None,
        opener: Callable | None = None,
    ):
        """ansible_key: the rotator's Ansible key file, which holds the key its leaf holds before
        each part logs in. inventory: the file, by default Ansible's. opener: what opens the
        requests to backup-server."""
        self.bao = bao
        self.ansible_key = ansible_key
        self.ssh = ssh or Ssh(bound=SSH_BOUND)
        self.inventory = inventory
        self.open = opener or exchange.opener(timeout=UPLOAD_BOUND)

    def take(self, say: Callable[[str], None]) -> list[str]:
        """Both parts, each a line to say once it is taken or has failed; what failed and why, a
        sentence a part."""
        failed = []
        for part, back_up in ((SNAPSHOT, self.snapshot), (SECRETS, self.secrets)):
            try:
                line = f"{part} is uploaded {back_up()}"
            except Exception as e:  # a part's failure stops neither the other nor the run
                line = f"{part} is not uploaded: {_why(e)}"
                failed.append(line)
            say(f"backup: {line}")
        return failed

    def snapshot(self) -> str:
        """The job run on the nodes, one after the other, until one has uploaded: by which, and what
        it says of the upload."""
        self.ansible_key.follow(self.bao)
        ended = []
        for node in read(self.inventory).hosts(OPENBAO):
            ran = self.ssh.run(node, ("sudo", "-n", "sh", "-c", START), "")
            last = (ran.output.strip().splitlines() or ["it logged nothing"])[-1].removeprefix(LOG)
            if ran.code == 0 and last.startswith(UPLOADED):
                return f"by {node} {last.removeprefix(UPLOADED)}"
            ended.append(f"{node} ({last if ran.code == 0 else said(ran, self.ssh.bound)})")
        raise BackupError(f"no node did: {', '.join(ended)}")

    def rendered(self) -> str:
        """srviac's secrets.yaml as it stands there now, with the values OpenBao holds now."""
        self.ansible_key.follow(self.bao)
        text = secretsfile.fetch(self.ssh, read(self.inventory))
        return secretsfile.render(text, self.bao)

    def secrets(self) -> str:
        """The rendered secrets.yaml uploaded: as which object."""
        body = self.rendered().encode()
        scope = self._call("GET", f"/credentials/{SCOPE}", self.bao.value(*MANAGEMENT))
        query = urllib.parse.urlencode({"filename": FILENAME, "valid_for": VALID_FOR})
        return f"as {self._call('POST', '/upload', scope['token'], body, query)['object']}"

    def _call(
        self, method: str, path: str, token: str, body: bytes | None = None, query: str = ""
    ) -> dict:
        """The JSON answer; any status but a 2xx is raised."""
        headers = {"Authorization": f"Bearer {token}"}
        if body is not None:
            headers["Content-Type"] = "application/octet-stream"
        url = f"{ADDR}{path}" + (f"?{query}" if query else "")
        answer = exchange.send(
            self.open,
            BackupServerError,
            f"{method} {path} on backup-server",
            method,
            url,
            body,
            headers,
        )
        if not answer.ok:
            raise answer.failed(answer.said().get("message"))
        return answer.json()


def _why(e: Exception) -> str:
    """The rotator's own errors say what they are, in words that hold no secret; of any other, whose
    words may quote what it failed on, only its name."""
    return str(e) if type(e).__module__.startswith("secret_rotator") else type(e).__name__
