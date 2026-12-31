"""The rotator's run state (design §3.4): one data leaf, kv/rotator/state, never a secret leaf's
metadata. Each of its data keys is a secret leaf's path, its value that leaf's state as a JSON
object, or `vm:<PVE name>`, its value the record of a VM a rotation started and could not shut down
(LeftUp). Every write is a KV v2 check-and-set, started again from a fresh read when another write
came first, so the nightly run and an operator's `run <path>` never lose each other's writes. A
write drops the state of a leaf it finds gone from the store and keeps every VM's record; the state
leaf itself is never deleted, since the rotator's policy grants no delete there."""

import dataclasses
import datetime
import json
from collections.abc import Callable, Collection
from dataclasses import dataclass, field

from secret_rotator.contract import STATE_LEAF
from secret_rotator.openbao import OpenBao, OpenBaoError

VM_PREFIX = "vm:"  # leads the data key of a VM's record: no leaf's path starts with it


@dataclass
class LeafState:
    """One secret leaf's run state. Status is one per leaf, as its last plan left it."""

    stamps: dict[str, str] = field(default_factory=dict)  # data key -> the ISO date it rotated
    status: str | None = None  # ok, failed, failed-activation or manual-due
    last_run: str | None = None  # an ISO timestamp, UTC
    last_error: str | None = None
    # What the last plan's activation read from the cluster: the ExternalSecrets it synced and the
    # workloads it derived.
    consumers: tuple[str, ...] = ()
    # The nightly run's backoff: how many nights in a row a plan of the leaf failed, and the
    # standing card the leaf waits on once that reached three, not retried until it is closed.
    failed_nights: int = 0
    held_by: str | None = None

    def dump(self) -> str:
        """The JSON object stored for the leaf: its fields that are set."""
        doc = {name: value for name, value in dataclasses.asdict(self).items() if value}
        return json.dumps(doc, sort_keys=True, separators=(",", ":"))

    @classmethod
    def load(cls, text: str) -> "LeafState":
        doc = json.loads(text)
        return cls(**doc | {"consumers": tuple(doc.get("consumers", ()))})


@dataclass(frozen=True)
class LeftUp:
    """A VM a rotation started and could not shut down: the rotator's to shut down until it is down
    or somebody else has started it again (vmsteps.shut_down)."""

    since: datetime.datetime  # when the shutdown that failed first was tried, UTC
    why: str  # why the last one failed

    def dump(self) -> str:
        doc = {"since": self.since.isoformat(timespec="seconds"), "why": self.why}
        return json.dumps(doc, sort_keys=True, separators=(",", ":"))

    @classmethod
    def load(cls, text: str) -> "LeftUp":
        doc = json.loads(text)
        return cls(datetime.datetime.fromisoformat(doc["since"]), doc["why"])


@dataclass(frozen=True)
class Stored:
    """The state leaf as read."""

    version: int  # its current version's number; 0: no state leaf yet
    leaves: dict[str, LeafState]  # by path
    vms: dict[str, LeftUp]  # by PVE name


def read(bao: OpenBao) -> Stored:
    version = bao.read(STATE_LEAF)
    if version is None:
        return Stored(0, {}, {})
    leaves, vms = {}, {}
    for name, text in version.data.items():
        if name.startswith(VM_PREFIX):
            vms[name.removeprefix(VM_PREFIX)] = LeftUp.load(text)
        else:
            leaves[name] = LeafState.load(text)
    return Stored(version.number, leaves, vms)


class State:
    """The run state as a process reads and writes it. leaves: the secret leaves the store held
    when the process read it, taken as still held. A write keeps the state of these and of the
    leaf it writes, and drops another leaf's only when the store no longer holds that leaf."""

    def __init__(self, bao: OpenBao, leaves: Collection[str]):
        self.bao = bao
        self.leaves = leaves

    def of(self, leaf: str) -> LeafState:
        return self.read().leaves.get(leaf, LeafState())

    def read(self) -> Stored:
        return read(self.bao)

    def update(self, leaf: str, change: Callable[[LeafState], None]) -> LeafState:
        """Applies change to the leaf's state as just read and writes it; returns the leaf's state
        as written."""

        def apply(stored: Stored) -> None:
            change(stored.leaves.setdefault(leaf, LeafState()))

        return self._write(apply, leaf).leaves[leaf]

    def leave_up(self, vm: str, left: LeftUp | None) -> None:
        """Writes the VM's record; None drops it."""

        def apply(stored: Stored) -> None:
            if left is None:
                stored.vms.pop(vm, None)
            else:
                stored.vms[vm] = left

        self._write(apply)

    def _write(self, change: Callable[[Stored], None], leaf: str | None = None) -> Stored:
        """Applies change to the state as just read and writes it by check-and-set, from a fresh
        read whenever another write came first; returns it as changed. leaf: the one it writes."""
        refused: OpenBaoError | None = None
        tried: int | None = None
        while True:
            stored = self.read()
            if stored.version == tried:
                # Refused, and nothing was written since: no other write came first.
                raise refused
            change(stored)
            data = {
                path: state.dump()
                for path, state in sorted(stored.leaves.items())
                if state != LeafState() and (path == leaf or self.holds(path))
            }
            data |= {VM_PREFIX + vm: left.dump() for vm, left in sorted(stored.vms.items())}
            try:
                self.bao.write(STATE_LEAF, data, cas=stored.version)
            except OpenBaoError as e:
                # A 400 is the check-and-set refused: another write came first.
                if e.status != 400:
                    raise
                tried, refused = stored.version, e
                continue
            return stored

    def holds(self, path: str) -> bool:
        # Checked after the state was read: state written for a leaf made since then moves the
        # state leaf's version, and the check-and-set refuses the write.
        return path in self.leaves or self.bao.metadata(path) is not None
