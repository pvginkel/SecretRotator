"""The generic KV steps (design §4.2): random.generate's default and shape, kv.write and kv.copy
as KV v2 patches with read-back and an undo to the version they started from; whether a plan's
kv.write may have landed (unwritten); and kv.stamp's one check-and-set write of the run state with
ISO-dated per-key stamps, after each key's expires_at written from what its plan staged, or
cleared, and its undo to what its first run found."""

import dataclasses
import datetime
import urllib.error

import pytest
from fixtures import edit, fields_of
from plans import COPY, LEAF, NOW, client, fake, lose_answer, put_state, run_state, state_of

from secret_rotator.contract import STATE_LEAF
from secret_rotator.kvsteps import (
    URLSAFE,
    KvCopy,
    KvStamp,
    KvWrite,
    RandomGenerate,
    unwritten,
)
from secret_rotator.model import StepFailed, expiry_name, value_name
from secret_rotator.openbao import OpenBaoError
from secret_rotator.state import LeafState

TRELLO = "eso/prd/trello/prd/trello"  # api-key, bearer-token, token
YOUTRACK = "jenkins/youtrack"  # admin-token, expiring 2027-01-31


class Ctx:
    def __init__(self, bao, **staged):
        self.bao = client(bao)
        self.state = run_state(bao)
        self.now = NOW
        self.values = dict(staged)

    def progress(self, detail):
        pass

    def stage(self, name, value):
        self.values[name] = value

    def staged(self, name):
        return self.values.get(name)

    def ask(self, request):
        raise AssertionError("a tool step asked the operator")


class TestRandomGenerate:
    def test_its_default_is_43_url_safe_characters_staged_under_the_key(self):
        ctx = Ctx(fake())
        assert RandomGenerate("token").run(ctx) == "43 characters"
        value = ctx.values[value_name("token")]
        assert len(value) == 43 and set(value) <= set(URLSAFE)

    def test_it_draws_a_new_value_each_plan(self):
        values = set()
        for _ in range(5):
            ctx = Ctx(fake())
            RandomGenerate("token").run(ctx)
            values.add(ctx.values[value_name("token")])
        assert len(values) == 5

    def test_a_re_run_keeps_the_value_already_staged(self):
        ctx = Ctx(fake(), **{value_name("token"): "staged"})
        RandomGenerate("token").run(ctx)
        assert ctx.values[value_name("token")] == "staged"

    def test_charset_and_length_set_the_shape(self):
        ctx = Ctx(fake())
        RandomGenerate("pin", length=8, charset="0123456789").run(ctx)
        assert ctx.values[value_name("pin")].isdigit() and len(ctx.values[value_name("pin")]) == 8

    @pytest.mark.parametrize("length, charset", [(0, URLSAFE), (8, "a"), (8, "abca"), (8, "")])
    def test_a_shape_that_cannot_be_drawn_fairly_is_refused(self, length, charset):
        with pytest.raises(ValueError):
            RandomGenerate("k", length=length, charset=charset)

    def test_it_is_silent_and_does_not_mutate(self):
        step = RandomGenerate("token")
        assert step.silent and not step.mutates and step.estimate == 0


class TestKvWrite:
    def test_it_patches_only_the_plan_s_keys_with_check_and_set(self):
        bao = fake()
        before = dict(bao.data(TRELLO))
        ctx = Ctx(bao, **{value_name("bearer-token"): "NEW"})
        assert KvWrite(TRELLO, ("bearer-token",)).run(ctx) == "v1 → v2"
        assert bao.data(TRELLO) == before | {"bearer-token": "NEW"}
        (_, _, _, body, ctype) = next(r for r in bao.requests if r[0] == "PATCH")
        assert body == {"data": {"bearer-token": "NEW"}, "options": {"cas": 1}}
        assert ctype == "application/merge-patch+json"

    def test_it_stages_the_version_it_starts_from_before_it_writes(self):
        bao = fake()
        ctx = Ctx(bao, **{value_name("token"): "NEW"})
        KvWrite(LEAF, ("token",)).run(ctx)
        assert ctx.values["kv.write:from"] == "1"

    def test_the_version_it_starts_from_is_staged_before_the_patch_request(self):
        bao = fake()
        ctx = Ctx(bao, **{value_name("token"): "NEW"})
        memo_at_patch = []
        real = bao.patch_data

        def patch_data(leaf, body, *a):
            memo_at_patch.append(ctx.values.get("kv.write:from"))
            return real(leaf, body, *a)

        bao.patch_data = patch_data
        KvWrite(LEAF, ("token",)).run(ctx)
        assert memo_at_patch == ["1"]

    def test_a_write_that_already_landed_is_a_no_op(self):
        bao = fake()
        ctx = Ctx(bao, **{value_name("token"): "NEW"})
        step = KvWrite(LEAF, ("token",))
        step.run(ctx)
        assert step.run(ctx) == "v1 → v2"
        assert len([r for r in bao.requests if r[0] == "PATCH"]) == 1

    def test_a_read_back_that_differs_fails(self):
        bao = fake()
        real = bao.patch_data
        bao.patch_data = lambda leaf, body, *a: real(leaf, body | {"data": {"token": "X"}}, *a)
        with pytest.raises(StepFailed, match="read-back"):
            KvWrite(LEAF, ("token",)).run(Ctx(bao, **{value_name("token"): "NEW"}))

    def test_a_key_without_a_staged_value_fails_before_anything_is_written(self):
        bao = fake()
        with pytest.raises(StepFailed, match="no new value is staged for token"):
            KvWrite(LEAF, ("token",)).run(Ctx(bao))
        assert bao.writes() == []

    def test_a_concurrent_write_is_refused_by_check_and_set(self):
        bao = fake()
        real = bao.get_data

        def racing(leaf, body, query, req):
            answer = real(leaf, body, query, req)
            bao.leaves[LEAF]["version"] = 7
            return answer

        bao.get_data = racing
        with pytest.raises(OpenBaoError, match="check-and-set"):
            KvWrite(LEAF, ("token",)).run(Ctx(bao, **{value_name("token"): "NEW"}))

    def test_its_undo_restores_the_values_of_the_version_it_started_from(self):
        bao = fake()
        before = dict(bao.data(TRELLO))
        ctx = Ctx(bao, **{value_name("bearer-token"): "NEW"})
        step = KvWrite(TRELLO, ("bearer-token",))
        step.run(ctx)
        bao.leaves[TRELLO]["data"]["api-key"] = "changed meanwhile"
        assert step.undo(ctx) == "v1's values back as v3"
        assert bao.data(TRELLO) == before | {"api-key": "changed meanwhile"}

    def test_its_undo_leaves_a_write_that_did_not_land_as_it_is(self):
        bao = fake()
        step = KvWrite(LEAF, ("token",))
        assert step.undo(Ctx(bao)) == "nothing was written"
        ctx = Ctx(bao, **{"kv.write:from": "1"})
        assert step.undo(ctx) == "holds v1's values"
        assert bao.writes() == []

    def test_its_undo_fails_when_the_version_it_started_from_is_gone(self):
        bao = fake()
        ctx = Ctx(bao, **{value_name("token"): "NEW"})
        step = KvWrite(LEAF, ("token",))
        step.run(ctx)
        bao.leaves[LEAF]["history"].clear()
        with pytest.raises(StepFailed, match="version 1 of"):
            step.undo(ctx)


class TestUnwritten:
    """Whether the new values never reached the primary leaf, as a step's undo asks it."""

    PATCH = ("PATCH", f"kv/data/{LEAF}")

    def write(self, bao, ctx, error=None):
        step = KvWrite(LEAF, ("token",))
        if error is None:
            return step.run(ctx)
        with pytest.raises(OpenBaoError, match=error):
            step.run(ctx)
        return None

    def ctx(self, bao):
        return Ctx(bao, **{value_name("token"): "NEW"})

    def test_until_the_kv_write_patches_the_leaf(self):
        bao = fake()
        ctx = self.ctx(bao)
        assert unwritten(ctx)
        bao.refuse["GET", f"kv/data/{LEAF}"] = 500
        self.write(bao, ctx, "HTTP 500")
        assert unwritten(ctx)
        bao.refuse.clear()
        KvCopy(COPY, "token", "token").run(ctx)
        assert unwritten(ctx)  # a copy's leaf is not the plan's
        self.write(bao, ctx)
        assert not unwritten(ctx)

    def test_a_write_its_undo_took_back_was_written_all_the_same(self):
        bao = fake()
        ctx = self.ctx(bao)
        self.write(bao, ctx)
        assert KvWrite(LEAF, ("token",)).undo(ctx) == "v1's values back as v3"
        assert not unwritten(ctx)

    def test_one_openbao_refused_never_reached_it(self):
        bao = fake()
        ctx = self.ctx(bao)
        for _ in range(2):  # a Retry refused as well
            bao.refuse[self.PATCH] = 403
            self.write(bao, ctx, "HTTP 403")
            assert unwritten(ctx) and bao.version(LEAF) == 1
            assert KvWrite(LEAF, ("token",)).undo(ctx) == "nothing was written"
        bao.refuse.clear()
        self.write(bao, ctx)
        assert not unwritten(ctx)

    @pytest.mark.parametrize("lost", ["answer", "request", "500"])
    def test_one_whose_outcome_is_not_known_counts_as_written(self, lost):
        bao = fake()
        ctx = self.ctx(bao)
        if lost == "answer":
            real = bao.patch_data

            def patch_data(*args):
                real(*args)
                raise urllib.error.URLError("the connection was reset")

            bao.patch_data = patch_data
        elif lost == "request":
            bao.broken[self.PATCH] = urllib.error.URLError("the connection was reset")
        else:
            bao.refuse[self.PATCH] = 500
        self.write(bao, ctx, "HTTP 500" if lost == "500" else "transport error")
        assert not unwritten(ctx)
        # A Retry that OpenBao refuses says nothing of the write before it.
        bao.broken.clear()
        bao.refuse[self.PATCH] = 403
        if lost != "answer":
            self.write(bao, ctx, "HTTP 403")
        assert not unwritten(ctx)

    @pytest.mark.parametrize("status", [403, 500])
    def test_a_refusal_after_which_the_leaf_cannot_be_read_counts_as_written(self, status):
        bao = fake()
        ctx = self.ctx(bao)

        def patch_data(*args):
            bao.refuse["GET", f"kv/data/{LEAF}"] = status
            return bao.answer(403, {"errors": ["permission denied"]})

        bao.patch_data = patch_data
        self.write(bao, ctx, f"^PATCH kv/data/{LEAF}: HTTP 403")
        assert not unwritten(ctx)

    def test_one_refused_over_another_writer_s_version_leaves_that_version_alone(self):
        bao = fake()
        ctx = self.ctx(bao)
        real = bao.patch_data

        def patch_data(leaf, *args):
            bao.new_version(leaf, bao.data(leaf) | {"token": "THEIRS"})
            return real(leaf, *args)

        bao.patch_data = patch_data
        self.write(bao, ctx, "check-and-set")
        assert unwritten(ctx)
        assert KvWrite(LEAF, ("token",)).undo(ctx) == "nothing was written"
        assert bao.data(LEAF)["token"] == "THEIRS" and bao.version(LEAF) == 2

    def test_a_refusal_it_cannot_record_counts_as_written_and_reads_as_it_was(self):
        bao = fake()
        ctx = self.ctx(bao)
        bao.refuse[self.PATCH] = 403
        stage = ctx.stage

        def refused(name, value):
            if value == "":
                raise OpenBaoError("POST the staging leaf: HTTP 403", 403)
            stage(name, value)

        ctx.stage = refused
        self.write(bao, ctx, f"^PATCH kv/data/{LEAF}: HTTP 403")
        assert not unwritten(ctx)


class TestKvCopy:
    def test_it_patches_the_one_copy_key_with_the_primary_s_new_value(self):
        bao = fake()
        ctx = Ctx(bao, **{value_name("token"): "NEW"})
        step = KvCopy(COPY, "token", "token")
        assert step.id == f"kv.copy:{COPY}#token" and step.mutates
        step.run(ctx)
        assert bao.data(COPY) == {"token": "NEW"}
        assert step.undo(ctx) == "v1's values back as v3"
        assert bao.data(COPY)["token"].startswith("SECRET-")


class TestKvStamp:
    def test_it_stamps_the_rotated_keys_and_the_status_in_one_write_of_the_run_state(self):
        bao = fake()
        put_state(bao, TRELLO, stamps={"token": "2026-01-01"}, status="failed")
        step = KvStamp(TRELLO, ("bearer-token",))
        assert step.silent and step.mutates
        step.run(Ctx(bao))
        (write,) = bao.writes()
        assert write[:2] == ("POST", f"kv/data/{STATE_LEAF}")
        assert write[3]["options"] == {"cas": 1}
        state = state_of(bao, TRELLO)
        assert state.stamps == {"token": "2026-01-01", "bearer-token": "2026-10-05"}
        assert state.status == "ok"
        assert state.last_run == "2026-10-05T04:30:00+00:00"
        assert "rotated_at_bearer-token" not in bao.meta(TRELLO)

    def test_it_clears_the_nightly_run_s_backoff(self):
        bao = fake()
        put_state(bao, TRELLO, failed_nights=3, held_by="ANS-9")
        KvStamp(TRELLO, ("bearer-token",)).run(Ctx(bao))
        state = state_of(bao, TRELLO)
        assert state.failed_nights == 0 and state.held_by is None

    def test_a_key_without_an_expiry_and_none_staged_has_nothing_written_on_its_metadata(self):
        bao = fake()
        before = dict(bao.meta(TRELLO))
        KvStamp(TRELLO, ("bearer-token",), ("ns/externalsecret/a",)).run(Ctx(bao))
        assert bao.meta(TRELLO) == before
        assert not [w for w in bao.writes() if w[1].startswith("kv/metadata/")]

    def test_it_writes_the_staged_expiry_into_the_key_s_entry_before_the_run_state(self):
        bao = fake()
        token = fields_of(bao.meta(TRELLO), "token")
        step = KvStamp(TRELLO, ("bearer-token",))
        detail = step.run(Ctx(bao, **{expiry_name("bearer-token"): "2027-01-03"}))
        assert detail == "bearer-token rotated 2026-10-05; bearer-token expires 2027-01-03"
        assert fields_of(bao.meta(TRELLO), "bearer-token") == {
            "kind": "random",
            "interval": "14d",
            "activate": "auto",
            "expires_at": "2027-01-03",
        }
        assert fields_of(bao.meta(TRELLO), "token") == token
        metadata, state = bao.writes()
        assert metadata[:2] == ("PATCH", f"kv/metadata/{TRELLO}")
        assert list(metadata[3]["custom_metadata"]) == ["rotation_bearer-token"]
        assert state[:2] == ("POST", f"kv/data/{STATE_LEAF}")

    def test_it_replaces_the_expiry_an_entry_held_and_rewrites_none_it_holds_already(self):
        bao = fake()
        edit(bao.meta(YOUTRACK), "admin-token", expires_at="2026-10-10")
        KvStamp(YOUTRACK, ("admin-token",)).run(
            Ctx(bao, **{expiry_name("admin-token"): "2027-01-03"})
        )
        assert fields_of(bao.meta(YOUTRACK), "admin-token")["expires_at"] == "2027-01-03"
        writes = len(bao.writes())
        KvStamp(YOUTRACK, ("admin-token",)).run(
            Ctx(bao, **{expiry_name("admin-token"): "2027-01-03"})
        )
        assert [w[1] for w in bao.writes()[writes:]] == [f"kv/data/{STATE_LEAF}"]

    def test_a_key_with_no_expiry_staged_has_the_one_its_entry_held_cleared(self):
        bao = fake()
        before = fields_of(bao.meta(YOUTRACK), "admin-token")
        detail = KvStamp(YOUTRACK, ("admin-token",)).run(Ctx(bao))
        assert detail == "admin-token rotated 2026-10-05; admin-token expiry cleared"
        assert fields_of(bao.meta(YOUTRACK), "admin-token") == {
            k: v for k, v in before.items() if k != "expires_at"
        }
        metadata, state = bao.writes()
        assert metadata[:2] == ("PATCH", f"kv/metadata/{YOUTRACK}")
        assert state[:2] == ("POST", f"kv/data/{STATE_LEAF}")

    def test_an_empty_staged_expiry_is_none(self):
        bao = fake()
        KvStamp(YOUTRACK, ("admin-token",)).run(Ctx(bao, **{expiry_name("admin-token"): ""}))
        assert "expires_at" not in fields_of(bao.meta(YOUTRACK), "admin-token")

    def test_each_key_of_the_plan_gets_its_own_expiry(self):
        bao = fake()
        edit(bao.meta(TRELLO), "token", expires_at="2026-10-01")
        step = KvStamp(TRELLO, ("bearer-token", "token"))
        step.run(Ctx(bao, **{expiry_name("bearer-token"): "2027-01-03"}))
        assert fields_of(bao.meta(TRELLO), "bearer-token")["expires_at"] == "2027-01-03"
        assert "expires_at" not in fields_of(bao.meta(TRELLO), "token")
        (metadata,) = [w for w in bao.writes() if w[1].startswith("kv/metadata/")]
        assert set(metadata[3]["custom_metadata"]) == {"rotation_bearer-token", "rotation_token"}

    def test_an_entry_gone_mid_plan_with_no_expiry_staged_is_stamped_all_the_same(self):
        bao = fake()
        del bao.meta(TRELLO)["rotation_bearer-token"]
        KvStamp(TRELLO, ("bearer-token",)).run(Ctx(bao))
        assert state_of(bao, TRELLO).stamps == {"bearer-token": "2026-10-05"}

    def test_an_entry_gone_mid_plan_fails_before_anything_is_stamped(self):
        bao = fake()
        del bao.meta(TRELLO)["rotation_bearer-token"]
        with pytest.raises(StepFailed, match=f"{TRELLO} has no entry rotation_bearer-token"):
            KvStamp(TRELLO, ("bearer-token",)).run(
                Ctx(bao, **{expiry_name("bearer-token"): "2027-01-03"})
            )
        assert bao.writes() == [] and state_of(bao, TRELLO) == LeafState()

    def test_a_leaf_gone_mid_plan_is_a_failure_not_a_stamp(self):
        bao = fake()
        del bao.leaves[TRELLO]
        with pytest.raises(StepFailed, match=f"no leaf {TRELLO}: it is gone from the store"):
            KvStamp(TRELLO, ("bearer-token",)).run(Ctx(bao))
        assert state_of(bao, TRELLO) == LeafState()


class TestKvStampUndo:
    """What a stamp wrote taken back, to what its first run found."""

    STATE = ("POST", f"kv/data/{STATE_LEAF}")
    ENTRY = ("PATCH", f"kv/metadata/{YOUTRACK}")
    FOUND = LeafState(
        stamps={"admin-token": "2026-09-21", "other": "2026-09-01"},
        status="ok",
        last_run="2026-09-21T04:30:00+00:00",
        consumers=("yt/externalsecret/old",),
        failed_nights=2,
    )

    def world(self, found=FOUND):
        """The leaf as the stamp finds it, its key expiring 2027-01-31, and a context with the new
        expiry staged."""
        bao = fake()
        put_state(bao, YOUTRACK, **dataclasses.asdict(found))
        return bao, Ctx(bao, **{expiry_name("admin-token"): "2027-06-30"})

    def step(self):
        return KvStamp(YOUTRACK, ("admin-token",), ("yt/externalsecret/new",))

    def fails(self, bao, ctx, landed):
        """The stamp's failure, recorded as the executor records it."""
        with pytest.raises((StepFailed, OpenBaoError)) as e:
            self.step().run(ctx)
        assert getattr(e.value, "landed", True) is landed
        put_state(bao, YOUTRACK, status="failed", last_error="it", last_run="tonight")

    def test_it_puts_back_the_expiry_the_stamp_the_consumers_and_the_backoff(self):
        bao, ctx = self.world()
        meta = dict(bao.meta(YOUTRACK))
        self.step().run(ctx)
        stamped = state_of(bao, YOUTRACK)
        assert stamped.consumers == ("yt/externalsecret/new",) and stamped.failed_nights == 0
        assert self.step().undo(ctx) == "what the stamp found is back"
        assert bao.meta(YOUTRACK) == meta and state_of(bao, YOUTRACK) == self.FOUND

    def test_it_takes_away_an_expiry_and_a_stamp_that_were_not_there(self):
        bao = fake()
        meta = dict(bao.meta(TRELLO))
        step = KvStamp(TRELLO, ("bearer-token", "token"))
        ctx = Ctx(bao, **{expiry_name("bearer-token"): "2027-01-03"})
        step.run(ctx)
        step.undo(ctx)
        assert bao.meta(TRELLO) == meta and state_of(bao, TRELLO) == LeafState()

    def test_it_puts_back_an_expiry_the_stamp_cleared(self):
        bao, ctx = self.world()
        meta = dict(bao.meta(YOUTRACK))
        ctx.values.clear()
        self.step().run(ctx)
        assert "expires_at" not in fields_of(bao.meta(YOUTRACK), "admin-token")
        self.step().undo(ctx)
        assert bao.meta(YOUTRACK) == meta

    def test_a_retry_on_a_later_day_does_not_take_the_half_for_what_it_found(self):
        bao, ctx = self.world()
        meta = dict(bao.meta(YOUTRACK))
        lose_answer(bao, *self.STATE)
        self.fails(bao, ctx, landed=True)
        ctx.now = NOW + datetime.timedelta(days=1)
        lose_answer(bao, *self.STATE)
        self.fails(bao, ctx, landed=True)
        assert state_of(bao, YOUTRACK).stamps["admin-token"] == "2026-10-06"
        self.step().undo(ctx)
        assert bao.meta(YOUTRACK) == meta
        assert state_of(bao, YOUTRACK) == dataclasses.replace(
            self.FOUND, status="failed", last_error="it", last_run="tonight"
        )

    def test_what_it_finds_is_staged_before_it_writes(self):
        bao, ctx = self.world()
        at_stage = []
        stage = ctx.stage
        ctx.stage = lambda name, value: (at_stage.append(bao.writes()), stage(name, value))
        self.step().run(ctx)
        assert at_stage == [[]] and len(bao.writes()) == 2

    def test_what_others_changed_since_stays_as_it_is(self):
        bao, ctx = self.world()
        self.step().run(ctx)
        edit(bao.meta(YOUTRACK), "admin-token", notes="changed since", interval="30d")
        put_state(bao, YOUTRACK, stamps={"other": "2026-10-04"})
        self.step().undo(ctx)
        fields = fields_of(bao.meta(YOUTRACK), "admin-token")
        assert (fields["notes"], fields["interval"]) == ("changed since", "30d")
        assert fields["expires_at"] == "2027-01-31"
        stamps = {"admin-token": "2026-09-21", "other": "2026-10-04"}
        assert state_of(bao, YOUTRACK).stamps == stamps

    def test_an_entry_gone_since_is_left_gone(self):
        bao, ctx = self.world()
        self.step().run(ctx)
        del bao.meta(YOUTRACK)["rotation_admin-token"]
        meta = dict(bao.meta(YOUTRACK))
        self.step().undo(ctx)
        assert bao.meta(YOUTRACK) == meta
        assert state_of(bao, YOUTRACK).stamps == self.FOUND.stamps

    def test_before_the_stamp_ran_there_is_nothing_to_put_back(self):
        bao, ctx = self.world()
        assert self.step().undo(ctx) == "nothing was stamped"
        assert bao.writes() == []

    def test_where_no_write_landed_it_writes_nothing(self):
        # A store that refuses the stamp's writes refuses the undo's too.
        bao, ctx = self.world()
        bao.broken[self.ENTRY] = TimeoutError("timed out")
        self.fails(bao, ctx, landed=True)
        bao.broken[self.STATE] = TimeoutError("timed out")
        writes = len(bao.writes())
        assert self.step().undo(ctx) == "holds what the stamp found"
        assert len(bao.writes()) == writes

    def test_where_the_expiry_alone_landed_it_puts_that_back_alone(self):
        bao, ctx = self.world()
        meta = dict(bao.meta(YOUTRACK))
        bao.refuse[self.STATE] = 403  # and stays refused
        self.fails(bao, ctx, landed=True)
        assert fields_of(bao.meta(YOUTRACK), "admin-token")["expires_at"] == "2027-06-30"
        assert self.step().undo(ctx) == "what the stamp found is back"
        assert bao.meta(YOUTRACK) == meta

    def test_a_second_undo_changes_nothing(self):
        bao, ctx = self.world()
        self.step().run(ctx)
        self.step().undo(ctx)
        put_state(bao, YOUTRACK, failed_nights=3, held_by="ANS-9")
        writes = len(bao.writes())
        assert self.step().undo(ctx) == "holds what the stamp found"
        assert len(bao.writes()) == writes

    @pytest.mark.parametrize("landed", [True, False])
    @pytest.mark.parametrize("since", [0, 1])
    def test_a_night_counted_before_the_undo_got_through_counts_on(self, landed, since):
        bao, ctx = self.world()
        if landed:
            lose_answer(bao, *self.STATE)
        else:
            bao.broken[self.STATE] = TimeoutError("timed out")
        self.fails(bao, ctx, landed=True)
        bao.broken.clear()
        put_state(bao, YOUTRACK, failed_nights=(0 if landed else 2) + since)
        self.step().undo(ctx)
        assert state_of(bao, YOUTRACK).failed_nights == 2 + since

    def test_the_card_a_leaf_waits_on_comes_back(self):
        bao, ctx = self.world(dataclasses.replace(self.FOUND, failed_nights=3, held_by="ANS-9"))
        self.step().run(ctx)
        self.step().undo(ctx)
        state = state_of(bao, YOUTRACK)
        assert (state.failed_nights, state.held_by) == (3, "ANS-9")

    @pytest.mark.parametrize("status", ["failed", "manual-due", None])
    def test_its_ok_goes_where_no_failure_was_recorded_over_it(self, status):
        found = dataclasses.replace(self.FOUND, status=status, last_error="before")
        bao, ctx = self.world(found)
        self.step().run(ctx)
        assert state_of(bao, YOUTRACK).status == "ok"
        self.step().undo(ctx)
        assert state_of(bao, YOUTRACK) == found

    @pytest.mark.parametrize(
        "at, how",
        [
            (("GET", f"kv/metadata/{YOUTRACK}"), "refused"),
            (("GET", f"kv/metadata/{YOUTRACK}"), "broken"),
            (("GET", f"kv/data/{STATE_LEAF}"), "broken"),
            (ENTRY, "refused"),
        ],
    )
    def test_a_failure_before_a_write_that_may_have_landed_reports_it_did_not_land(self, at, how):
        bao, ctx = self.world()
        if how == "refused":
            bao.refuse[at] = 403
        else:
            bao.broken[at] = TimeoutError("timed out")
        self.fails(bao, ctx, landed=False)

    def test_so_does_the_run_state_s_write_refused_where_no_expiry_was_written(self):
        bao, ctx = self.world()
        ctx.values[expiry_name("admin-token")] = "2027-01-31"  # the entry's own
        bao.refuse[self.STATE] = 403
        self.fails(bao, ctx, landed=False)

    def test_a_write_whose_outcome_is_not_known_counts_as_landed(self):
        for at in (self.ENTRY, self.STATE):
            for status in (None, 500):
                bao, ctx = self.world()
                if status is None:
                    bao.broken[at] = TimeoutError("timed out")
                else:
                    bao.refuse[at] = status
                self.fails(bao, ctx, landed=True)
