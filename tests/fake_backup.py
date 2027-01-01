"""The backup as the runs call it (Backup.take): both parts uploaded at once, unless the test has
some fail, holds it on a cue, or looks at the world as it is when it is taken."""

from secret_rotator.backup import SECRETS, SNAPSHOT

BOTH = [f"backup: {part} is uploaded" for part in (SNAPSHOT, SECRETS)]
REFUSED = f"{SECRETS} is not uploaded: POST /upload on backup-server: HTTP 500"


class FakeBackup:
    """failed: what take returns of the parts that did; its lines are theirs, or both parts'."""

    def __init__(self, *failed, cue=None, taking=lambda: None):
        self.failed = list(failed)
        self.cue = cue
        self.taking = taking
        self.taken = 0

    def take(self, say):
        self.taken += 1
        self.taking()
        if self.cue is not None:
            self.cue.holding.set()
            self.cue.verdicts.get(timeout=10)
            self.cue.holding.clear()
        for line in [f"backup: {part}" for part in self.failed] or BOTH:
            say(line)
        return list(self.failed)


def backed_up(bao, ansible_key):
    """A backup as the command line makes it (cli.main)."""
    return FakeBackup()
