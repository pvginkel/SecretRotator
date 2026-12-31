"""The generic steps every rotation through KV uses (design §4.2): random.generate, kv.write,
kv.copy and kv.stamp; and the marker text a kind with marker leaves rewrites. No detail or error
they report carries a value."""

import contextlib
import json
import secrets
import string
from collections.abc import Mapping

from secret_rotator.contract import MARKER_VALUE, dump_entry, entry_name, load_entry
from secret_rotator.model import (
    Context,
    Step,
    StepFailed,
    expiry_name,
    not_landed,
    value_name,
)
from secret_rotator.openbao import OpenBaoError, Version
from secret_rotator.state import LeafState

URLSAFE = string.ascii_letters + string.digits + "-_"
# 43 URL-safe characters carry more than 32 random bytes: above Kibana's 32-character
# encryptionKey minimum (slice 044 close-out A8).
DEFAULT_LENGTH = 43
WRITE = "kv.write"  # the type and the id of a plan's one write of its primary leaf


class RandomGenerate(Step):
    """A new value for one data key, staged before anything uses it; a re-run keeps it."""

    type = "random.generate"
    silent = True

    def __init__(self, key: str, *, length: int = DEFAULT_LENGTH, charset: str = URLSAFE):
        if length < 1:
            raise ValueError(f"length {length}: not a whole number from 1")
        if len(charset) < 2 or len(set(charset)) != len(charset):
            raise ValueError("charset: not two or more distinct characters")
        super().__init__(f"random.generate:{key}", f"generate a new {key}")
        self.key = key
        self.length = length
        self.charset = charset

    def run(self, ctx: Context) -> str:
        name = value_name(self.key)
        if ctx.staged(name) is None:
            ctx.stage(name, "".join(secrets.choice(self.charset) for _ in range(self.length)))
        return f"{self.length} characters"


class Marker(Step):
    """Stages a marker key's new text for the kv.write: the marker text and when it rotated, so
    each rotation is a KV version. A key that does not hold the marker text is a credential the
    write would overwrite: the step fails there. Its type is its kind's (approle.marker), a step
    of that kind's plans."""

    silent = True

    def __init__(self, kind: str, leaf: str, key: str):
        self.type = f"{kind}.marker"
        super().__init__(f"{self.type}:{key}", f"the new marker text of {key}")
        self.leaf = leaf
        self.key = key

    def run(self, ctx: Context) -> str:
        name = value_name(self.key)
        if ctx.staged(name) is None:
            current = ctx.bao.read(self.leaf)
            held = None if current is None else current.data.get(self.key)
            if held is None or not held.startswith(MARKER_VALUE):
                raise StepFailed(
                    f"{self.leaf}#{self.key} does not hold the marker text: it is no marker leaf"
                )
            ctx.stage(name, f"{MARKER_VALUE}; rotated {ctx.now.isoformat(timespec='seconds')}")
        return "staged"


def _current(ctx: Context, leaf: str) -> Version:
    version = ctx.bao.read(leaf)
    if version is None:
        raise StepFailed(f"{leaf} cannot be read: no such leaf, or its current version is deleted")
    return version


def _holds(version: Version, values: Mapping[str, str | None]) -> bool:
    return all(version.data.get(key) == value for key, value in values.items())


def _from_name(step: str) -> str:
    """The staging name of the version a KvPatch started from, by the step's id: it stands while a
    patch of the step has landed or may have, and is empty when OpenBao refused every one."""
    return f"{step}:from"


def unwritten(ctx: Context) -> bool:
    """Whether the plan's new values never reached its primary leaf: its kv.write sent no patch, or
    OpenBao refused each. One whose outcome is not known, its answer lost, the rotator killed over
    it or the leaf unreadable after a refusal, counts as written, and so does one a rollback has
    undone: a version of the leaf holds the values."""
    return not ctx.staged(_from_name(WRITE))


class KvPatch(Step):
    """Patches data keys of one leaf to staged values by KV v2 patch, so the leaf's other keys are
    never rewritten, and verifies them by read-back. The version it started from is staged before
    it writes, and cleared again when OpenBao refuses the patch, the leaf read again does not hold
    the new values and no run before it may have landed; its undo patches the same keys back to
    their values in that version."""

    mutates = True

    def __init__(self, id: str, title: str, leaf: str, values: Mapping[str, str]):
        super().__init__(id, title)
        self.leaf = leaf
        self.values = dict(values)  # data key -> the staging name of its new value

    def _verify(self, ctx: Context, want: Mapping[str, str | None]) -> None:
        if not _holds(_current(ctx, self.leaf), want):
            raise StepFailed(f"the read-back of {self.leaf} does not hold what was written")

    def run(self, ctx: Context) -> str:
        want = {key: ctx.staged(name) for key, name in self.values.items()}
        if missing := sorted(key for key, value in want.items() if value is None):
            raise StepFailed(f"no new value is staged for {', '.join(missing)}")
        current = _current(ctx, self.leaf)
        memo = _from_name(self.id)
        first = not ctx.staged(memo)
        if first:
            ctx.stage(memo, str(current.number))
        start = ctx.staged(memo)
        if _holds(current, want):
            return f"v{start} → v{current.number}"
        try:
            version = ctx.bao.patch(self.leaf, want, cas=current.number)
        except OpenBaoError as e:
            if first and e.refused:
                # The answer may be to the client's own read after a patch that landed, so the
                # leaf says whether this one did.
                with contextlib.suppress(OpenBaoError):  # uncleared, it counts as written
                    found = ctx.bao.read(self.leaf)
                    if found is None or not _holds(found, want):
                        ctx.stage(memo, "")
            raise
        self._verify(ctx, want)
        return f"v{start} → v{version}"

    def undo(self, ctx: Context) -> str:
        memo = ctx.staged(_from_name(self.id))
        if not memo:
            return "nothing was written"
        start = int(memo)
        old = ctx.bao.read(self.leaf, version=start)
        if old is None:
            raise StepFailed(f"version {start} of {self.leaf} cannot be read: it is deleted")
        want = {key: old.data.get(key) for key in self.values}
        current = _current(ctx, self.leaf)
        if _holds(current, want):
            return f"holds v{start}'s values"
        version = ctx.bao.patch(self.leaf, want, cas=current.number)
        self._verify(ctx, want)
        return f"v{start}'s values back as v{version}"


class KvWrite(KvPatch):
    """The new values of the plan's keys, written to the primary leaf."""

    type = WRITE

    def __init__(self, leaf: str, keys: tuple[str, ...]):
        super().__init__(WRITE, f"write {leaf}", leaf, {k: value_name(k) for k in keys})


class KvCopy(KvPatch):
    """The new value of a primary key, written to one copy key."""

    type = "kv.copy"

    def __init__(self, leaf: str, key: str, of: str):
        super().__init__(
            f"kv.copy:{leaf}#{key}", f"copy to {leaf}#{key}", leaf, {key: value_name(of)}
        )


FOUND = "kv.stamp:found"  # the staging name of what the first run of a plan's kv.stamp found


def _expiries(meta: Mapping[str, str], keys: tuple[str, ...]) -> dict[str, str | None]:
    """The expires_at of each key the metadata has an entry for; None: the entry has none."""
    return {
        key: load_entry(meta[name]).get("expires_at")
        for key in keys
        if (name := entry_name(key)) in meta
    }


def _expiry_patch(meta: Mapping[str, str], expiries: Mapping[str, str | None]) -> dict[str, str]:
    """The metadata patch that gives each key's entry its expires_at, None for none, and keeps the
    entry's other fields. An entry that holds it already is not in the patch."""
    patch = {}
    for key, expires in expiries.items():
        name = entry_name(key)
        fields = load_entry(meta[name])
        if fields.pop("expires_at", None) == expires:
            continue
        if expires is not None:
            fields["expires_at"] = expires
        patch[name] = dump_entry(fields)
    return patch


class KvStamp(Step):
    """Records the rotation once it took effect (design §3.2, §3.4): first each rotated key's
    expires_at in its entry, the expiry its plan staged for it, cleared where it staged none or
    an empty one; then, in one check-and-set write of the run state, the rotated keys' stamps, the
    leaf's status ok and last run, the nightly run's backoff cleared, and its consumers: what the
    plan's activation read from the cluster, none when it read nothing. The core appends it to
    every plan (design R20).

    Its first run stages what it found before it writes anything. Its undo puts that back, whether
    neither, one or both of the writes landed, and only that: each key's expires_at and stamp or
    their absence, the consumers and the backoff; the status and last run too where no failure was
    recorded over them. A failure before the first write, and that write refused, report that the
    step did not land."""

    type = "kv.stamp"
    silent = True
    mutates = True

    def __init__(self, leaf: str, keys: tuple[str, ...], consumers: tuple[str, ...] = ()):
        super().__init__("kv.stamp", f"stamp {', '.join(keys)}")
        self.leaf = leaf
        self.keys = keys
        self.consumers = consumers

    def run(self, ctx: Context) -> str:
        today = ctx.now.date().isoformat()
        expiries = {k: ctx.staged(expiry_name(k)) or None for k in self.keys}

        def stamp(state: LeafState) -> None:
            state.stamps |= dict.fromkeys(self.keys, today)
            state.status = "ok"
            state.last_run = ctx.now.isoformat(timespec="seconds")
            state.consumers = self.consumers
            state.failed_nights = 0
            state.held_by = None

        sent = 0
        try:
            meta = ctx.bao.metadata(self.leaf)
            if meta is None:
                raise StepFailed(
                    f"no leaf {self.leaf}: it is gone from the store, so nothing is stamped"
                )
            held = _expiries(meta, self.keys)
            for key, expires in expiries.items():
                if expires is not None and key not in held:
                    raise StepFailed(
                        f"{self.leaf} has no entry {entry_name(key)}: its expiry cannot be written"
                    )
            if ctx.staged(FOUND) is None:
                found = {"expiries": held, "state": ctx.state.of(self.leaf).dump()}
                ctx.stage(FOUND, json.dumps(found))
            if patch := _expiry_patch(meta, {key: expiries[key] for key in held}):
                sent += 1
                ctx.bao.patch_metadata(self.leaf, patch)
            sent += 1
            ctx.state.update(self.leaf, stamp)
        except Exception as e:
            if sent == 0 or (sent == 1 and isinstance(e, OpenBaoError) and e.refused):
                raise not_landed(e) from e
            raise
        expire = "".join(f"; {k} expires {d}" for k, d in expiries.items() if d is not None)
        cleared = [key for key, was in held.items() if was is not None and expiries[key] is None]
        clear = "".join(f"; {key} expiry cleared" for key in cleared)
        return f"{', '.join(self.keys)} rotated {today}{expire}{clear}"

    def undo(self, ctx: Context) -> str:
        memo = ctx.staged(FOUND)
        if memo is None:
            return "nothing was stamped"
        doc = json.loads(memo)
        found = LeafState.load(doc["state"])

        def put_back(state: LeafState) -> None:
            for key in self.keys:
                state.stamps.pop(key, None)
                if key in found.stamps:
                    state.stamps[key] = found.stamps[key]
            state.consumers = found.consumers
            # Fewer than the stamp found: it cleared them, and these are counted since.
            if state.failed_nights < found.failed_nights:
                state.failed_nights += found.failed_nights
            state.held_by = state.held_by or found.held_by
            if state.status == "ok":
                state.status, state.last_run = found.status, found.last_run

        # What stands as the stamp found it is not written: a store that refused the stamp's write
        # refuses this one too, and the rollback would stop over a write that never landed.
        state = ctx.state.of(self.leaf)
        held = state.dump()
        put_back(state)
        stamped = state.dump() != held
        if stamped:
            ctx.state.update(self.leaf, put_back)
        meta = ctx.bao.metadata(self.leaf) or {}
        expiries = {k: d for k, d in doc["expiries"].items() if entry_name(k) in meta}
        patch = _expiry_patch(meta, expiries)
        if patch:
            ctx.bao.patch_metadata(self.leaf, patch)
        return "what the stamp found is back" if stamped or patch else "holds what the stamp found"
