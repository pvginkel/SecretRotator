"""`secret-rotator ui` (design §7): the operator's terminal UI over every rotation with a step of
theirs."""

import datetime
import os
from collections.abc import Callable, Mapping, MutableMapping

from secret_rotator.ansiblekey import AnsibleKey
from secret_rotator.audit import live_store
from secret_rotator.backup import Backup
from secret_rotator.cluster import Cluster
from secret_rotator.executor import Executor, Renderer
from secret_rotator.listing import listed
from secret_rotator.lock import Lock, holder_name
from secret_rotator.openbao import OpenBao
from secret_rotator.plan import Kind, Plan
from secret_rotator.state import State
from secret_rotator.ui.app import RotatorApp


def full_colour(environ: MutableMapping[str, str]) -> None:
    """Truecolor unless the environment names a colour system: the VS Code task's chain hands the
    app TERM=xterm and no COLORTERM, from which Textual draws 16 colours (R95). Textual reads
    os.environ when the app is constructed."""
    if "COLORTERM" not in environ and "TEXTUAL_COLOR_SYSTEM" not in environ:
        environ["COLORTERM"] = "truecolor"


def main(
    bao: OpenBao,
    kinds: Mapping[str, Kind],
    cluster: Cluster,
    today: datetime.date,
    notify: Callable[[str], None] | None,
    *,
    backup: Backup,
    ansible_key: AnsibleKey | None = None,
) -> int:
    """notify: where each failure is told in Telegram, None while no chat is committed.
    backup: what follows each plan that has ended, and a tried one that quitting leaves unfinished.
    ansible_key: the rotator's Ansible key file, which follows its leaf (Executor): the UI outlives
    the rotations of other runs."""
    store = live_store(bao, runs=True)
    rotations = listed(store, kinds, cluster)
    state = State(bao, store)
    lock = Lock(bao, holder_name("ui"))

    def executor(plan: Plan, renderer: Renderer) -> Executor:
        return Executor(
            bao, plan, renderer, lock, state=state, dry_run=False, ansible_key=ansible_key
        )

    full_colour(os.environ)
    now = datetime.datetime.now().astimezone()
    app = RotatorApp(
        rotations, today=today, now=now, executor=executor, backup=backup, notify=notify
    )
    app.run()
    return 0
