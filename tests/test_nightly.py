"""The nightly run, `secret-rotator run` without a path (design §8), against doubles of OpenBao,
the cluster, YouTrack and Telegram: the lock, the dry run, the due set oldest first under the cap
and kinds_enabled, admission and the manual warnings, the health gate, a failed plan rolled back by
the run and the backoff after three nights, two plans of one night on a VM that is off, a VM a
rotation left up tried again after the plans, the backup every night ends with, and the standing
card."""

import datetime
import functools
import itertools
import json

import pytest
from fake_backup import BOTH, REFUSED, FakeBackup
from fake_cluster import ROTATOR, FakeCluster, token_in, token_secret
from fake_hub import HUB, FakeHub
from fake_openbao import ROLE_ID, SECRET_ID, TOKEN
from fake_pve import FakePve, FakeVm, no_command
from fake_telegram import CHAT, FakeTelegram
from fake_telegram import TOKEN as BOT
from fake_youtrack import TAG, FakeYouTrack
from fake_youtrack import TOKEN as JEEVES
from fixtures import annotated, edit
from plans import (
    COPY,
    LEAF,
    NOW,
    Journal,
    RandomLike,
    Tool,
    fake,
    flight_of,
    left_up_of,
    lose_answer,
    put_left_up,
    put_state,
    state_of,
)
from test_kinds import KINDS
from test_vmsteps import Clock

from secret_rotator import card, nightly
from secret_rotator.ansiblekey import AnsibleKey
from secret_rotator.cluster import Cluster
from secret_rotator.contract import LOCK_LEAF, STATE_LEAF
from secret_rotator.kinds.youtrack_token import YouTrackToken
from secret_rotator.kinds.youtrack_token.steps import COUNTERPART
from secret_rotator.openbao import OpenBao
from secret_rotator.state import LeftUp
from secret_rotator.switches import Switches
from secret_rotator.telegram import Telegram
from secret_rotator.vmsteps import DEV_VM, STEADY, Pve
from secret_rotator.youtrack import YouTrack

TODAY = NOW.date()
TRELLO = "eso/prd/trello/prd/trello"  # random bearer-token, auto: ExternalSecret trello
BOT_LEAF = "eso/prd/bot/prd/config"  # manual telegram-bot-token, 365 d
WEBHOOK = "eso/prd/yt/prd/webhook"  # random, activated by a Jenkins job
STRAY = "shared/stray"
DAY = datetime.timedelta(days=1)
NOT_ANNOTATED = {}


def world(*, due=(LEAF, TRELLO)):
    """The compliant store with the rotator's own leaves; of the random leaves only those in due
    are due. WEBHOOK is never due here: its Jenkins job is test_jenkinssteps'."""
    bao = fake()
    own = {
        "rotator/telegram": {"token": BOT},
        "rotator/youtrack": {"token": JEEVES},
        "iac/rotator-approle": {"role_id": ROLE_ID, "secret_id": SECRET_ID},
    }
    for leaf, data in own.items():
        bao.leaves[leaf] = {
            "data": data,
            "meta": annotated({key: {"kind": "none"} for key in data}),
        }
    for leaf, key in ((LEAF, "token"), (TRELLO, "bearer-token"), (WEBHOOK, "token")):
        if leaf not in due:
            put_state(bao, leaf, stamps={key: TODAY.isoformat()})
    put_state(bao, BOT_LEAF, stamps={"telegram-bot-token": TODAY.isoformat()})
    return bao


def manual_due_in(bao, days):
    """The bot leaf's manual telegram-bot-token falls due that many days from today."""
    stamp = TODAY + datetime.timedelta(days=days - 365)
    put_state(bao, BOT_LEAF, stamps={"telegram-bot-token": stamp.isoformat()})


class Night:
    """Nightly runs against one world's doubles."""

    def __init__(self, bao=None, *, kinds=KINDS, opener=None):
        self.bao = bao or world()
        self.cluster = FakeCluster()
        self.youtrack = FakeYouTrack()
        self.telegram = FakeTelegram()
        self.kinds = kinds
        self.opener = opener or self.bao
        self.pve = self.ansible_key = None
        self.backup = FakeBackup()
        self.lines = []
        # A step that runs again writes another mark on its target only with another time.
        self.ticks = itertools.count()

    def __call__(self, now=NOW, **switches):
        self.lines.clear()
        settings = {
            "dry_run": False,
            "paused": False,
            "kinds_enabled": frozenset({"random"}),
            "max_rotations_per_run": 10,
            "card_tag": TAG,
            "telegram_chat_id": CHAT,
        } | switches
        return nightly.run(
            OpenBao(opener=self.opener, token=TOKEN),
            Cluster(self.cluster.kube()),
            self.kinds,
            Switches(**settings),
            youtrack=self.card_client,
            telegram=self.bot,
            backup=self.backup,
            out=self.lines.append,
            holder="run on srviac, pid 7",
            now=lambda: now + datetime.timedelta(microseconds=next(self.ticks)),
            pve=self.pve,
            ansible_key=self.ansible_key,
        )

    def card_client(self, token):
        assert token() == JEEVES
        return YouTrack(token, opener=self.youtrack)

    def bot(self, token, chat):
        assert token == BOT
        return Telegram(token, chat, opener=self.telegram)

    def log(self):
        return "\n".join(self.lines)

    def card(self):
        (issue,) = self.youtrack.open()
        return issue


class TestTheLock:
    def test_held_at_the_start_it_is_told_once_and_the_night_ends_there(self):
        bao = world()
        since = "2026-10-05T04:12:09+00:00"
        bao.leaves[LOCK_LEAF] = {
            "data": {
                "holder": "run x/y on c1, pid 9",
                "since": since,
                "plan": "random plan of x/y",
            },
            "meta": {},
        }
        night = Night(bao)
        assert night() == 0
        (message,) = night.telegram.messages
        assert "kv/rotator/lock held by run x/y on c1, pid 9 since 2026-10-05T04:12:09" in message
        assert "it ran nothing tonight" in message
        assert bao.writes() == [] and bao.data(LOCK_LEAF)["holder"] == "run x/y on c1, pid 9"
        assert night.youtrack.requests == []
        # The cluster: no read, the run health alone pushed.
        assert [r[0] for r in night.cluster.requests] == ["PUT"]
        assert night.cluster.pushes() == ["nightly"]

    def test_taken_mid_run_no_further_plan_starts_and_the_rest_is_reported(self):
        bao = world()

        def operator_takes_it_after_the_first_plan(req):
            answer = bao(req)
            body = json.loads(req.data) if req.data else {}
            if req.full_url.endswith(f"/kv/data/{LOCK_LEAF}") and body.get("data") == {}:
                entry = bao.leaves[LOCK_LEAF]
                entry["data"] = {"holder": "run a/b", "since": "now", "plan": "manual plan of a/b"}
                entry["version"] += 1
            return answer

        night = Night(bao, opener=operator_takes_it_after_the_first_plan)
        assert night() == 0
        assert state_of(bao, LEAF).stamps["token"] == TODAY.isoformat()
        assert "bearer-token" not in state_of(bao, TRELLO).stamps
        lock_message, digest = night.telegram.messages
        assert "held by run a/b" in lock_message and "started no plan after it" in lock_message
        assert "Rotated 1:" in digest


class TestDryRun:
    def test_it_plans_every_due_plan_of_the_enabled_kinds_and_writes_nothing(self):
        bao = world()
        manual_due_in(bao, 0)
        night = Night(bao)
        assert night(dry_run=True) == 0
        assert bao.writes() == [] and night.cluster.patches() == []
        log = night.log()
        assert "── random plan of eso/prd/app/prd/token (token) · due: never rotated" in log
        assert (
            "kv.write" in log
            and "k8s.rollout                   roll out app-prd/deployment/app" in log
        )
        assert BOT_LEAF not in log  # manual is not in kinds_enabled
        (digest,) = night.telegram.messages
        assert digest.startswith("Dry run. Secret rotation, 2026-10-05\nWould rotate 2:\n")
        assert f"• random plan of {TRELLO} (bearer-token)" in digest

    def test_it_is_not_capped_it_plans_every_due_plan(self):
        night = Night()
        night(dry_run=True, max_rotations_per_run=1)
        log = night.log()
        for leaf in (LEAF, TRELLO):
            plan = log.split(f"── random plan of {leaf}")[1].split("──")[0]
            assert "kv.write" in plan and "k8s.rollout" in plan
        (digest,) = night.telegram.messages
        assert digest.startswith("Dry run. Secret rotation, 2026-10-05\nWould rotate 2:\n")
        assert "past the cap" not in log + digest

    def test_its_card_is_marked_as_a_dry_run(self):
        bao = world()
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        night = Night(bao)
        night(dry_run=True)
        issue = night.card()
        assert issue["description"].startswith("Open as of 2026-10-05 (dry run).")
        assert f"- `{STRAY}`: rotation_x: missing" in issue["description"]
        assert bao.writes() == []


class TestTheDueSet:
    def test_due_plans_rotate_and_are_stamped_and_a_quiet_night_after_touches_nothing(self):
        night = Night()
        assert night() == 0
        bao = night.bao
        assert state_of(bao, LEAF).stamps["token"] == TODAY.isoformat()
        assert state_of(bao, TRELLO).stamps["bearer-token"] == TODAY.isoformat()
        assert bao.data(COPY)["token"] == bao.data(LEAF)["token"] != f"SECRET-{LEAF}-token"
        assert bao.data(LOCK_LEAF) == {}
        (digest,) = night.telegram.messages
        assert "Rotated 2:" in digest and "SECRET" not in digest
        assert night.youtrack.writes() == []  # nothing open: no card
        writes = len(bao.writes())
        assert night(now=NOW + DAY) == 0
        assert len(bao.writes()) == writes and len(night.telegram.messages) == 1
        assert night.youtrack.writes() == []
        assert "telegram: a quiet night, nothing to send" in night.lines

    def test_the_cap_takes_the_oldest_first_and_the_next_night_the_rest(self):
        bao = world()
        put_state(bao, LEAF, stamps={"token": (TODAY - 15 * DAY).isoformat()})
        put_state(bao, TRELLO, stamps={"bearer-token": (TODAY - 30 * DAY).isoformat()})
        night = Night(bao)
        night(max_rotations_per_run=1)
        assert state_of(bao, TRELLO).stamps["bearer-token"] == TODAY.isoformat()
        assert state_of(bao, LEAF).stamps["token"] != TODAY.isoformat()
        assert "1 more due past the cap of 1" in night.telegram.messages[-1]
        night(max_rotations_per_run=1)
        assert state_of(bao, LEAF).stamps["token"] == TODAY.isoformat()

    def test_the_first_pass_drains_every_unstamped_key_under_the_cap(self):
        bao = world()
        night = Night(bao)
        night(max_rotations_per_run=1)
        assert "token" in state_of(bao, LEAF).stamps
        assert "bearer-token" not in state_of(bao, TRELLO).stamps
        night(now=NOW + DAY, max_rotations_per_run=1)
        assert state_of(bao, TRELLO).stamps["bearer-token"] == (TODAY + DAY).isoformat()


class TestAdmission:
    def test_a_plan_with_an_operator_step_is_not_started_and_its_leaf_is_manual_due(self):
        bao = world(due=())
        manual_due_in(bao, 0)
        before = dict(bao.data(BOT_LEAF))
        night = Night(bao)
        assert night(kinds_enabled=frozenset({"random", "manual"})) == 0
        assert state_of(bao, BOT_LEAF).status == "manual-due" and flight_of(bao, BOT_LEAF) is None
        assert bao.data(BOT_LEAF) == before and night.cluster.patches() == []
        line = f"Manual rotation of telegram-bot-token at `{BOT_LEAF}` is due"
        assert night.telegram.messages == [f"Secret rotation, 2026-10-05\n{line}"]
        assert f"### Manual rotations due\n- {line}" in night.card()["description"]

    def test_an_external_key_is_warned_of_and_marked_due_as_a_manual_one(self):
        bao = world(due=())
        edit(
            bao.leaves[BOT_LEAF]["meta"],
            "telegram-bot-token",
            kind="external",
            activate="none",
            notes="Rotated at the vendor.",
        )
        before = dict(bao.data(BOT_LEAF))
        night = Night(bao)
        line = f"Manual rotation of telegram-bot-token at `{BOT_LEAF}` is due"
        manual_due_in(bao, 28)
        night(kinds_enabled=frozenset({"random", "external"}))
        on = TODAY + 28 * DAY
        assert night.telegram.messages == [
            f"Secret rotation, 2026-10-05\n{line} in 28 days, on {on}"
        ]
        manual_due_in(bao, 0)
        assert night(now=NOW + DAY, kinds_enabled=frozenset({"random", "external"})) == 0
        assert state_of(bao, BOT_LEAF).status == "manual-due" and flight_of(bao, BOT_LEAF) is None
        assert bao.data(BOT_LEAF) == before
        assert state_of(bao, BOT_LEAF).stamps["telegram-bot-token"] == str(TODAY - 365 * DAY)
        assert f"### Manual rotations due\n- {line}" in night.card()["description"]

    @pytest.mark.parametrize("status", ["failed", "failed-activation"])
    def test_a_manual_due_leaf_keeps_the_failed_status_of_its_other_plan(self, status):
        bao = world(due=())
        manual_due_in(bao, 0)
        put_state(bao, BOT_LEAF, status=status, last_error="the job failed")
        night = Night(bao)
        assert night(kinds_enabled=frozenset({"random", "manual"})) == 0
        assert state_of(bao, BOT_LEAF).status == status
        assert f"`{BOT_LEAF}`: {status}, rolled back" in night.card()["description"]

    @pytest.mark.parametrize("days", [28, 21, 14, 13, 7, 1])
    def test_a_manual_rotation_is_warned_28_21_and_14_days_ahead_then_nightly(self, days):
        bao = world(due=())
        manual_due_in(bao, days)
        night = Night(bao)
        night(kinds_enabled=frozenset({"random", "manual"}))
        on = TODAY + datetime.timedelta(days=days)
        unit = "day" if days == 1 else "days"
        line = f"Manual rotation of telegram-bot-token at `{BOT_LEAF}` is due in {days} {unit}"
        assert night.telegram.messages == [f"Secret rotation, 2026-10-05\n{line}, on {on}"]
        assert state_of(bao, BOT_LEAF).status is None and night.youtrack.writes() == []

    @pytest.mark.parametrize("days", [29, 27, 22, 20, 15, 300])
    def test_between_those_days_it_is_quiet(self, days):
        bao = world(due=())
        manual_due_in(bao, days)
        night = Night(bao)
        night(kinds_enabled=frozenset({"random", "manual"}))
        assert night.telegram.messages == []

    def test_the_warning_days(self):
        warned = [d for d in range(-3, 40) if nightly.warns(TODAY + d * DAY, TODAY)]
        assert warned == [*range(-3, 14), 14, 21, 28]
        assert nightly.warns(datetime.date.min, TODAY)

    def test_one_line_per_leaf_its_keys_grouped_by_when_they_fall_due(self):
        keys = [("b", TODAY), ("a", datetime.date.min), ("c", TODAY + 14 * DAY)]
        assert nightly.manual_line("eso/x", keys, TODAY) == (
            "Manual rotation of a, b at `eso/x` is due; of c due in 14 days, on 2026-10-19"
        )


class TestHealthFirst:
    def test_a_plan_whose_target_is_not_healthy_is_skipped_onto_the_card_without_telegram(self):
        night = Night(world(due=(LEAF,)))
        app = night.cluster.get("applications", "argocd-prd", "app-prd")
        app["status"]["health"]["status"] = "Degraded"
        assert night() == 0
        bao = night.bao
        assert "token" not in state_of(bao, LEAF).stamps and bao.data(LEAF)["token"].startswith(
            "SECRET-"
        )
        assert night.telegram.messages == [] and night.cluster.patches() == []
        assert (
            f"- `{LEAF}`: its random plan of token: app-prd/deployment/app: its Argo Application "
            "app-prd is Degraded"
        ) in night.card()["description"]
        app["status"]["health"]["status"] = "Healthy"
        night(now=NOW + DAY)
        assert state_of(bao, LEAF).stamps["token"] == (TODAY + DAY).isoformat()
        assert "1 resolved" in night.card()["comments"][-1]

    def test_a_plan_whose_application_is_not_synced_is_skipped_onto_the_card(self):
        bao = world(due=(LEAF,))
        edit(bao.meta(LEAF), "token", activate="argocd-sync:app-prd")
        night = Night(bao)
        app = night.cluster.get("applications", "argocd-prd", "app-prd")
        app["status"]["sync"]["status"] = "OutOfSync"
        assert night() == 0
        assert "token" not in state_of(bao, LEAF).stamps
        assert night.telegram.messages == [] and night.cluster.patches() == []
        assert (
            f"- `{LEAF}`: its random plan of token: Argo Application app-prd is OutOfSync, Healthy"
        ) in night.card()["description"]
        app["status"]["sync"]["status"] = "Synced"
        night(now=NOW + DAY)
        assert state_of(bao, LEAF).stamps["token"] == (TODAY + DAY).isoformat()
        (requested,) = [body for _, body in night.cluster.patches() if "operation" in body]
        assert requested["operation"]["initiatedBy"] == {"username": "secret-rotator"}


class TestFailure:
    def test_a_failed_plan_is_rolled_back_told_due_again_and_the_run_goes_on(self):
        bao = world()
        bao.refuse["PATCH", f"kv/data/{COPY}"] = 403
        night = Night(bao)
        assert night() == 0
        state = state_of(bao, LEAF)
        assert bao.data(LEAF)["token"] == f"SECRET-{LEAF}-token"
        assert state.status == "failed" and state.failed_nights == 1
        assert flight_of(bao, LEAF) is None
        assert "rotator/staging/random/" + LEAF not in bao.leaves
        assert state_of(bao, TRELLO).stamps["bearer-token"] == TODAY.isoformat()
        failure, digest = night.telegram.messages
        assert failure.startswith(
            f"The random plan of {LEAF} (token) failed at copy to {COPY}#token: PATCH "
            f"kv/data/{COPY}: HTTP 403"
        )
        assert failure.endswith("The run rolls it back; the leaf is due again.")
        assert f"• random plan of {LEAF} (token): rolled back" in digest
        assert (
            f"- `{LEAF}`: failed, rolled back, due again: PATCH kv/data/{COPY}"
            in (night.card()["description"])
        )
        del bao.refuse["PATCH", f"kv/data/{COPY}"]
        night(now=NOW + DAY)
        state = state_of(bao, LEAF)
        assert state.status == "ok" and state.failed_nights == 0
        assert night.card()["description"].endswith("Nothing is open.")

    def test_a_failed_rollback_is_told_too_and_left_for_run(self):
        night = Night(world(due=(LEAF,)))
        night.cluster.stuck.add("app-prd/app")
        night()
        failure, rollback, _ = night.telegram.messages
        assert "failed at roll out app-prd/deployment/app" in failure
        assert rollback.startswith(
            f"The rollback of the random plan of {LEAF} (token) failed at again: roll out "
            "app-prd/deployment/app"
        )
        assert rollback.endswith(f"`secret-rotator run {LEAF}` continues it.")
        assert flight_of(night.bao, LEAF).step == "k8s.rollout:app-prd/deployment/app"
        night.cluster.stuck.clear()
        night(now=NOW + DAY)
        assert "not started: the leaf has its random plan in flight" in night.log()
        assert f"`secret-rotator run {LEAF}` takes it up" in night.card()["description"]

    def test_a_plan_whose_abort_is_refused_stays_stopped_for_run(self):
        journal = Journal()
        kinds = {"random": RandomLike(Tool("deliver", journal, fail=1, undoable=False))}
        night = Night(world(), kinds=kinds)
        assert night() == 0
        failure, digest = night.telegram.messages
        assert "It is not rolled back: deliver cannot be taken back. It stays stopped" in failure
        assert flight_of(night.bao, LEAF).step == "deliver"
        assert state_of(night.bao, TRELLO).stamps["bearer-token"] == TODAY.isoformat()
        assert f"random plan of {LEAF} (token): stopped for `secret-rotator run {LEAF}`" in digest

    def test_a_plan_whose_step_without_an_undo_did_not_land_is_rolled_back(self):
        deliver = Tool("deliver", Journal(), fail=1, undoable=False, landed=False)
        night = Night(world(), kinds={"random": RandomLike(deliver)})
        assert night() == 0
        failure, digest = night.telegram.messages
        assert failure.endswith("The run rolls it back; the leaf is due again.")
        assert f"• random plan of {LEAF} (token): rolled back" in digest
        assert flight_of(night.bao, LEAF) is None
        assert night.bao.data(LEAF)["token"] == f"SECRET-{LEAF}-token"

    def test_a_plan_that_breaks_off_outside_its_steps_does_not_end_the_run(self):
        bao = world()
        bao.refuse["DELETE", f"kv/metadata/rotator/staging/random/{LEAF}"] = 403
        night = Night(bao)
        assert night() == 0
        failure, digest = night.telegram.messages
        assert failure.startswith(f"The random plan of {LEAF} (token) broke off: DELETE")
        assert state_of(bao, TRELLO).stamps["bearer-token"] == TODAY.isoformat()
        assert "Failed 1:" in digest and bao.data(LOCK_LEAF) == {}

    def test_three_failed_nights_hold_the_leaf_until_its_card_is_closed(self):
        journal = Journal()
        kinds = {"random": RandomLike(Tool("deliver", journal, fail=99))}
        night = Night(world(due=(LEAF,)), kinds=kinds)
        for n in range(3):
            night(now=NOW + n * DAY)
        state = state_of(night.bao, LEAF)
        assert state.failed_nights == 3 and state.held_by == "ANS-101"
        assert "not retried while this card is open" in night.card()["description"]
        runs, messages = len(journal), len(night.telegram.messages)
        night(now=NOW + 3 * DAY)
        assert len(journal) == runs and len(night.telegram.messages) == messages
        night.card()["resolved"] = True
        night(now=NOW + 4 * DAY)
        assert len(journal) > runs and state_of(night.bao, LEAF).failed_nights == 1
        assert state_of(night.bao, LEAF).held_by is None
        assert night.card()["idReadable"] == "ANS-102"

    @pytest.mark.parametrize("nights", [0, 2])
    def test_a_stamp_that_landed_without_its_answer_is_taken_back_and_the_night_counts(
        self, nights
    ):
        bao = world(due=(LEAF,))
        edit(bao.meta(LEAF), "token", expires_at="2026-10-20")
        put_state(bao, LEAF, stamps={"token": "2026-09-01"}, failed_nights=nights)
        meta = dict(bao.meta(LEAF))
        lose_answer(bao, "POST", f"kv/data/{STATE_LEAF}")
        night = Night(bao)
        assert night() == 0
        assert "failed at stamp token" in night.telegram.messages[0]
        assert "rolled back" in night.telegram.messages[-1]
        assert flight_of(bao, LEAF) is None and bao.meta(LEAF) == meta
        assert bao.data(LEAF)["token"] == f"SECRET-{LEAF}-token"
        state = state_of(bao, LEAF)
        assert state.stamps == {"token": "2026-09-01"} and state.status == "failed"
        assert state.failed_nights == nights + 1
        assert state.held_by == ("ANS-101" if nights else None)
        night(now=NOW + DAY)
        rotated = {"token": "2026-09-01" if nights else (TODAY + DAY).isoformat()}
        assert state_of(bao, LEAF).stamps == rotated  # due again, but for the one that waits

    def test_a_plan_that_cannot_be_built_goes_on_the_card(self):
        bao = world(due=(LEAF,))
        edit(bao.meta(LEAF), "token", activate="jenkins-credential:app-token")
        edit(bao.meta(COPY), "token", activate="jenkins-credential:app-token")
        night = Night(bao)
        assert night() == 0
        assert night.telegram.messages == []
        assert (
            f"- `{LEAF}`: its random plan of token: {COPY}'s rotation_token activate "
            "jenkins-credential:app-token: rotation_token names the credential too, and it takes "
            "one value"
        ) in night.card()["description"]


class TestTwoPlansOnAVmThatIsOff:
    BOOT = 120  # seconds

    def test_the_second_starts_it_again_seconds_after_the_first_shut_it_down(self):
        step = Tool("on-vm", Journal())
        step.vms = (DEV_VM,)
        clock = Clock()

        def started():
            clock.later(self.BOOT, lambda: setattr(vm, "agent", no_command))

        def stopped():
            vm.agent = None

        vm = FakeVm(DEV_VM, 919, "pve", started=started, stopped=stopped, agent=None)
        cluster = FakePve([vm], clock=clock.clock)
        night = Night(world(due=(LEAF, TRELLO)), kinds={"random": RandomLike(step)})
        night.pve = Pve(cluster, sleep=clock.sleep, clock=clock.clock)
        assert night() == 0
        assert step.journal == [("run", "on-vm")] * 2
        assert cluster.commands() == [("pve", "start"), ("pve", "shutdown")] * 2
        assert clock.now == 2 * (self.BOOT + STEADY) and vm.status == "stopped"
        assert night.lines.count(f"    {DEV_VM} shut down on pve") == 2
        today = TODAY.isoformat()
        assert state_of(night.bao, LEAF).stamps == {"token": today}
        assert state_of(night.bao, TRELLO).stamps == {"bearer-token": today}
        assert left_up_of(night.bao) == {} and night.youtrack.writes() == []


class TestAVmLeftUp:
    """srvk8sdev, started by a plan that could not shut it down: its record stands since NOW."""

    REFUSED = (
        "qm shutdown 919 --timeout 300 --forceStop 1 on pve exited 255: shutdown failed: refused"
    )
    ITEM = (
        f"`{DEV_VM}`: a rotation started it and could not shut it down on 2026-10-05; every "
        f"nightly run tries again: "
    )
    KEY_LEAF = "iac/ansible-ssh-key"

    def left_up(self, *, bao=None, status="running", refused=(), kinds=KINDS):
        """A night of an estate with srvk8sdev on pve, by default left up since NOW, and nothing
        due."""
        night = Night(bao or world(due=()), kinds=kinds)
        if bao is None:
            put_left_up(night.bao, DEV_VM, why=self.REFUSED)
        self.now = NOW
        self.vm = FakeVm(DEV_VM, 919, "pve", status)
        self.cluster = FakePve([self.vm], refused=set(refused), now=lambda: self.now)
        clock = Clock()
        night.pve = Pve(self.cluster, sleep=clock.sleep, clock=clock.clock)
        return night

    def night_of(self, night, days=1, **switches):
        self.now = NOW + days * DAY
        return night(now=self.now, **switches)

    def item(self, night):
        """The items of the open card's section on the VMs left up."""
        section = night.card()["description"].split("### VMs left up\n")[1]
        return section.split("\n\n")[0].splitlines()

    def test_it_is_shut_down_under_the_lock_and_its_record_goes(self):
        night = self.left_up()
        locks = []
        self.vm.stopped = lambda: locks.append(dict(night.bao.data(LOCK_LEAF)))
        assert self.night_of(night) == 0
        assert self.vm.status == "stopped" and left_up_of(night.bao) == {}
        (held,) = locks
        assert (held["holder"], held["plan"]) == (
            "run on srviac, pid 7",
            f"shutdown of {DEV_VM}",
        )
        assert night.bao.data(LOCK_LEAF) == {}
        assert f"    {DEV_VM} shut down on pve" in night.lines
        assert night.youtrack.writes() == [] and night.telegram.messages == []
        calls, writes = len(self.cluster.calls), len(night.bao.writes())
        self.night_of(night, 2)
        assert (len(self.cluster.calls), len(night.bao.writes())) == (calls, writes)

    def test_it_logs_in_with_the_key_the_leaf_holds_then(self, tmp_path):
        night = self.left_up()
        night.bao.leaves[self.KEY_LEAF] = {
            "data": {"private": "SECRET-now"},
            "meta": annotated({"private": {"kind": "none"}}),
        }
        night.ansible_key = AnsibleKey(tmp_path / "login", tmp_path / "copy")
        night.ansible_key.login.write_text("SECRET-before")
        logins, run = [], self.cluster.run

        def logged(host, remote, stdin):
            logins.append(night.ansible_key.login.read_text())
            return run(host, remote, stdin)

        self.cluster.run = logged
        self.night_of(night)
        assert set(logins) == {"SECRET-now"} and self.vm.status == "stopped"

    def test_still_up_it_is_on_the_card_the_same_every_night_until_a_run_shuts_it_down(self):
        night = self.left_up(refused={"shutdown"})
        assert self.night_of(night) == 0
        assert self.item(night) == [f"- {self.ITEM}{self.REFUSED}"]
        assert left_up_of(night.bao) == {DEV_VM: LeftUp(NOW, self.REFUSED)}
        assert night.telegram.messages == []
        writes = len(night.youtrack.writes())
        self.night_of(night, 2)
        assert len(night.youtrack.writes()) == writes and night.card()["comments"] == []
        self.cluster.down = {"pve", "pve1", "pve2"}
        self.night_of(night, 3)
        (item,) = self.item(night)
        assert item.startswith(f"- {self.ITEM}no PVE node lists the cluster's VMs: on pve it ")
        self.cluster.down, self.cluster.refused = set(), set()
        self.night_of(night, 4)
        assert "VMs left up" not in night.card()["description"]
        assert night.card()["comments"][-1].startswith("2026-10-09: 0 new, 1 resolved.")
        assert night.telegram.messages == []

    def test_one_tonight_s_plan_leaves_up_is_tried_after_the_plans_and_on_tonight_s_card(self):
        step = Tool("on-vm", Journal())
        step.vms = (DEV_VM,)
        night = self.left_up(
            bao=world(due=(LEAF,)),
            status="stopped",
            refused={"shutdown"},
            kinds={"random": RandomLike(step)},
        )
        assert night() == 0
        assert self.cluster.commands() == [("pve", "start"), *[("pve", "shutdown")] * 2]
        assert flight_of(night.bao, LEAF) is None and "Rotated 1:" in night.telegram.messages[0]
        assert left_up_of(night.bao)[DEV_VM].since == NOW
        assert self.item(night) == [f"- {self.ITEM}{self.REFUSED}"]

    def test_without_the_inventory_that_names_the_nodes_it_and_the_plans_on_it_go_on_the_card(
        self, tmp_path
    ):
        step = Tool("on-vm", Journal())
        step.vms = (DEV_VM,)
        night = self.left_up(bao=world(due=(LEAF,)), kinds={"random": RandomLike(step)})
        put_left_up(night.bao, DEV_VM, why=self.REFUSED)
        night.pve.inventory = tmp_path / "hosts.yml"
        why = (
            f"the Ansible inventory {night.pve.inventory} cannot be read: No such file or directory"
        )
        assert night() == 0
        assert f"    cannot be built: {why}" in night.lines
        assert f"`{LEAF}`: its random plan of token: {why}" in night.card()["description"]
        assert self.item(night) == [f"- {self.ITEM}no PVE node to ask for {DEV_VM}: {why}"]
        assert list(left_up_of(night.bao)) == [DEV_VM] and self.cluster.calls == []

    def test_one_somebody_else_started_again_is_left_running_and_off_the_card(self):
        night = self.left_up()
        self.vm.since = NOW + DAY / 2
        self.night_of(night)
        assert self.vm.status == "running" and self.cluster.commands() == []
        assert left_up_of(night.bao) == {} and night.youtrack.writes() == []
        assert f"    {DEV_VM} was started again by somebody else: left running" in night.lines

    @pytest.mark.parametrize(
        ("status", "listed", "line"),
        [
            ("stopped", True, f"{DEV_VM} is stopped already"),
            ("running", False, f"{DEV_VM} does not exist"),
        ],
    )
    def test_one_stopped_or_gone_loses_its_record(self, status, listed, line):
        night = self.left_up(status=status)
        self.cluster.vms = [self.vm] if listed else []
        self.night_of(night)
        assert left_up_of(night.bao) == {} and f"    {line}" in night.lines
        assert self.cluster.commands() == [] and night.youtrack.writes() == []

    def test_one_on_an_offline_node_keeps_its_record(self):
        night = self.left_up()
        self.cluster.offline = {"pve"}
        self.night_of(night)
        (left,) = left_up_of(night.bao).values()
        assert left.since == NOW
        assert left.why.startswith(f"the PVE cluster does not show whether {DEV_VM} exists: ")
        assert self.item(night) == [f"- {self.ITEM}{left.why}"]

    def test_a_dry_run_lists_it_and_shuts_nothing_down(self):
        night = self.left_up()
        assert self.night_of(night, dry_run=True) == 0
        assert self.cluster.calls == [] and night.bao.writes() == []
        assert night.lines.count("    not shut down: a dry run") == 1
        assert self.item(night) == [f"- {self.ITEM}{self.REFUSED}"]

    def test_while_somebody_else_holds_the_lock_it_waits_for_the_next_night(self):
        bao = world(due=())
        put_left_up(bao, DEV_VM, why=self.REFUSED)
        night = self.left_up(bao=bao)

        def taken_since_the_night_began(req):
            if req.full_url.endswith("/kv/metadata/shared/wifi"):
                bao.leaves[LOCK_LEAF] = {
                    "data": {"holder": "run a/b", "since": "now", "plan": "manual plan of a/b"},
                    "meta": {},
                }
            return bao(req)

        night.opener = taken_since_the_night_began
        assert self.night_of(night) == 0
        assert self.cluster.calls == [] and set(left_up_of(bao)) == {DEV_VM}
        assert (
            "    not shut down: the lock is held: run a/b holds it since now for the manual plan "
            "of a/b"
        ) in night.lines
        assert self.item(night) == [f"- {self.ITEM}{self.REFUSED}"]
        assert night.telegram.messages == []

    @pytest.mark.parametrize(
        "broken",
        ["the first read", "the lock's take", "its release", "the read under it", "a bug"],
    )
    def test_a_try_that_goes_wrong_stops_neither_the_card_the_digest_nor_the_metrics(self, broken):
        bao = world(due=(LEAF,))
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        put_left_up(bao, DEV_VM, why=self.REFUSED)
        night = self.left_up(bao=bao, refused={"shutdown"})
        trying, run = [], self.cluster.run

        def opener(req):
            """The night's plan takes the lock and releases it and its leaf's state is read, then
            the try reads the records and takes the lock."""
            lock = f"kv/data/{LOCK_LEAF}"
            asked = [r[:2] for r in bao.requests]
            writes = asked.count(("POST", lock))
            last = max((n for n, r in enumerate(asked) if r == ("POST", lock)), default=0)
            read = ("GET", f"kv/data/{STATE_LEAF}") in asked[last:]
            if writes == 2 and read and broken == "the first read":
                bao.refuse["GET", f"kv/data/{STATE_LEAF}"] = 403
            if writes == 2 and broken == "the lock's take":
                bao.refuse["POST", lock] = 403
            if writes == 3 and broken == "the read under it":
                bao.refuse["GET", f"kv/data/{STATE_LEAF}"] = 403
            return bao(req)

        def answered(host, remote, stdin):
            trying.append(remote)
            if broken == "its release":
                bao.refuse["POST", f"kv/data/{LOCK_LEAF}"] = 403
            if broken == "a bug":
                raise RuntimeError("a bug")
            return run(host, remote, stdin)

        night.opener, self.cluster.run = opener, answered
        assert self.night_of(night) == 0
        assert bool(trying) is (broken in ("its release", "a bug"))
        (digest,) = night.telegram.messages
        assert "Rotated 1:" in digest
        description = night.card()["description"]
        assert f"- `{STRAY}`: rotation_x: missing" in description
        why = "RuntimeError: a bug" if broken == "a bug" else self.REFUSED
        assert self.item(night) == [f"- {self.ITEM}{why}"]
        unread = broken in ("the first read", "the read under it")
        pushed = {"audit", "nightly"} | (set() if unread else {"state"})
        assert set(night.cluster.pushgateway.groups) == pushed
        assert night.cluster.pushgateway.value("nightly", "secret_rotator_run_success") == 1


class TestTheStandingCard:
    def test_it_is_created_as_a_task_with_the_tag(self):
        bao = world(due=())
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        night = Night(bao)
        night()
        issue = night.card()
        assert issue["customFields"] == {"Type": "Task", "State": "New"} and issue["tags"] == [TAG]
        assert issue["summary"] == card.SUMMARY and "SECRET" not in issue["description"]
        assert issue["description"].startswith("Open as of 2026-10-05.\n")

    def test_an_open_card_is_commented_with_what_changed_and_rewritten(self):
        bao = world(due=())
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        night = Night(bao)
        old = card.render(
            [card.Section("Findings", ("`gone/leaf`: rotation_token: missing",))],
            TODAY - DAY,
            dry_run=False,
        )
        night.youtrack.card(old)
        night()
        issue = night.card()
        assert f"- `{STRAY}`: rotation_x: missing" in issue["description"]
        (comment,) = issue["comments"]
        assert comment.startswith("2026-10-05: 1 new, 1 resolved.\n\nNew:\n")
        assert "Resolved:\n- `gone/leaf`: rotation_token: missing" in comment
        before = len(night.youtrack.writes())
        night(now=NOW + DAY)
        assert len(night.youtrack.writes()) == before  # nothing changed: nothing touched

    def test_args_the_kinds_plugin_cannot_use_are_a_finding_on_it(self):
        bao = world(due=())
        edit(bao.leaves[TRELLO]["meta"], "bearer-token", args={"length": 0})
        night = Night(bao)
        night()
        finding = f"`{TRELLO}`: rotation_bearer-token: args: length: not a whole number from 1"
        assert f"- {finding}" in night.card()["description"]

    def test_a_rollout_target_prd_does_not_hold_is_a_finding_on_it_until_it_is_back(self):
        bao = world(due=(LEAF, TRELLO))
        edit(bao.meta(COPY), "token", activate="k8s-rollout:app-prd/deployment/gone")
        night = Night(bao)
        assert night() == 0
        finding = f"`{COPY}`: rotation_token: activate: the prd cluster has no "
        assert f"- {finding}app-prd/deployment/gone" in night.card()["description"]
        assert "token" not in state_of(bao, LEAF).stamps  # its primary is blocked
        assert state_of(bao, TRELLO).stamps["bearer-token"] == TODAY.isoformat()
        edit(bao.meta(COPY), "token", activate="k8s-rollout:app-prd/deployment/app")
        assert night(now=NOW + DAY) == 0
        assert state_of(bao, LEAF).stamps["token"] == (TODAY + DAY).isoformat()
        assert "Nothing is open." in night.card()["description"]

    def test_youtrack_down_the_rotations_still_run_and_the_run_exits_non_zero(self):
        night = Night(world(due=(LEAF,)))
        night.youtrack.down = True
        assert night() == 1
        assert state_of(night.bao, LEAF).stamps["token"] == TODAY.isoformat()
        assert "error: the open card cannot be looked up" in night.log()


class TestTheCardToken:
    def test_its_rotation_switches_the_card_to_the_new_token_before_the_old_is_revoked(self):
        bao = world(due=())
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        hub = FakeHub()
        hub.user("u-operator", "operator", admin=True)
        hub.user("u-jeeves", "jeeves")
        jeeves = hub.token("u-jeeves", "Secret Rotator card")
        own = {"token": {"kind": "youtrack-token", "interval": "365d", "activate": "none"}}
        bao.leaves["rotator/youtrack"] = {"data": {"token": jeeves}, "meta": annotated(own)}
        admin = hub.token("u-operator", "Secret Rotator", scope=(HUB,))
        bao.leaves[COUNTERPART[0]] = {"data": {"token": admin}, "meta": annotated(own)}
        put_state(bao, COUNTERPART[0], stamps={"token": TODAY.isoformat()})
        put_state(bao, "jenkins/youtrack", stamps={"admin-token": TODAY.isoformat()})
        night = Night(bao, kinds={**KINDS, "youtrack-token": YouTrackToken(hub)})
        bearers = []  # each request's to the card, in order
        night.youtrack.takes = lambda token: bearers.append(token) or hub.takes(token)
        clients = []

        def card_client(token):
            clients.append(YouTrack(token, opener=night.youtrack))
            return clients[-1]

        night.card_client = card_client
        at_revoke = []
        hub.before_revoke = lambda token: at_revoke.append(clients[0].token())
        assert night(kinds_enabled=frozenset({"random", "youtrack-token"})) == 0
        new = bao.data("rotator/youtrack")["token"]
        assert new != jeeves and at_revoke == [new]
        assert not hub.takes(jeeves) and hub.takes(new)
        assert state_of(bao, "rotator/youtrack").stamps["token"] == TODAY.isoformat()
        assert bearers[0] == jeeves and set(bearers[1:]) == {new}
        assert f"- `{STRAY}`: rotation_x: missing" in night.card()["description"]
        assert "Rotated 1:" in night.telegram.messages[0]


class TestTheClusterToken:
    def test_its_rotation_switches_the_run_to_the_new_token_before_the_old_is_deleted(self):
        bao = world(due=())
        night = Night(bao)
        prd = night.cluster
        prd.static = set()
        prd.add("secrets", token_secret("kube-system", "secret-rotator-token", "secret-rotator"))
        own = token_in(prd.get("secrets", "kube-system", "secret-rotator-token"))
        prd.kube = functools.partial(FakeCluster.kube, prd, own)
        entry = {
            "token": {
                "kind": "k8s-sa-token",
                "args": {"clusters": ["prd"]},
                "interval": "365d",
                "activate": "none",
            }
        }
        bao.leaves["iac/rotator-k8s-token"] = {"data": {"token": own}, "meta": annotated(entry)}
        assert night(kinds_enabled=frozenset({"random", "k8s-sa-token"})) == 0
        new = bao.data("iac/rotator-k8s-token")["token"]
        assert new != own and prd.whose(own) is None and prd.whose(new) == ROTATOR
        requests = [(method, path) for method, path, _ in prd.requests]
        delete = requests.index(
            ("DELETE", "/api/v1/namespaces/kube-system/secrets/secret-rotator-token")
        )
        assert set(prd.bearers[:delete]) == {own, new}
        assert set(prd.bearers[delete:]) == {new}
        assert prd.pushes() == ["state", "audit", "nightly"]
        assert state_of(bao, "iac/rotator-k8s-token").stamps["token"] == TODAY.isoformat()
        assert "Rotated 1:" in night.telegram.messages[0]


class TestTelegram:
    def test_without_a_chat_id_nothing_is_sent_and_the_log_says_what_was_not(self):
        night = Night(world(due=(LEAF,)))
        assert night(telegram_chat_id=None) == 0
        assert night.telegram.messages == []
        assert "telegram: no telegram_chat_id is committed, so this is not sent:" in night.lines

    def test_telegram_down_the_run_exits_non_zero(self):
        night = Night(world(due=(LEAF,)))
        night.telegram.down = True
        assert night() == 1
        assert state_of(night.bao, LEAF).stamps["token"] == TODAY.isoformat()
        assert "error: a Telegram message was not sent: sendMessage: HTTP 502" in night.log()
        assert BOT not in night.log()


def test_the_log_carries_no_secret_value():
    night = Night()
    night()
    assert "SECRET" not in night.log()


def locked(bao):
    """The world with its lock held by an operator's run."""
    bao.leaves[LOCK_LEAF] = {
        "data": {"holder": "run x/y on c1", "since": "now", "plan": "random plan of x/y"},
        "meta": {},
    }
    return bao


class TestTheBackup:
    """The night's last act but the card, the digest and the metrics."""

    def test_it_follows_every_night_but_a_paused_one(self):
        """A paused one never gets here (test_cli)."""
        for night, switches in (
            (Night(), {}),
            (Night(world(due=())), {}),  # a night that rotates nothing
            (Night(), {"dry_run": True}),
            (Night(locked(world())), {}),
            (Night(locked(world())), {"dry_run": True}),
        ):
            assert night(**switches) == 0
            assert night.backup.taken == 1
            assert [line for line in night.lines if line.startswith("backup: ")] == BOTH

    def test_it_is_taken_after_the_last_write_and_before_the_card_and_the_digest(self):
        vm = FakeVm(DEV_VM, 919, "pve", status="running")
        bao = world()
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        put_left_up(bao, DEV_VM)
        night = Night(bao)
        night.pve = Pve(FakePve([vm]))
        seen = []

        def taking():
            stamps = [state_of(bao, leaf).stamps for leaf in (LEAF, TRELLO)]
            seen.append((stamps, left_up_of(bao), vm.status, len(bao.writes())))
            assert bao.data(LOCK_LEAF) == {}
            assert night.youtrack.writes() == [] and night.telegram.messages == []
            assert night.cluster.pushes() == []

        night.backup.taking = taking
        assert night() == 0
        (((leaf, trello), left_up, status, writes),) = seen
        assert leaf["token"] == trello["bearer-token"] == TODAY.isoformat()
        assert left_up == {} and status == "stopped"
        assert writes == len(bao.writes())
        assert night.youtrack.writes() and night.telegram.messages and night.cluster.pushes()

    def test_it_follows_a_night_whose_plan_failed(self):
        kinds = {**KINDS, "random": RandomLike(Tool("t", Journal(), fail=1))}
        night = Night(world(due=(LEAF,)), kinds=kinds)
        seen = []
        night.backup.taking = lambda: seen.append(flight_of(night.bao, LEAF))
        assert night() == 0
        assert seen == [None]  # rolled back by then

    def test_one_that_failed_is_on_the_card_and_in_telegram_also_on_a_quiet_night(self):
        night = Night(world(due=()))
        night.backup = FakeBackup(REFUSED)
        assert night() == 0  # neither the outcome nor the exit status is the backup's
        assert night.cluster.pushgateway.value("nightly", "secret_rotator_run_success") == 1
        assert f"backup: {REFUSED}" in night.lines
        assert night.telegram.messages == [
            f"Secret rotation, 2026-10-05\nThe backup failed, and the next run takes it again:\n"
            f"• {REFUSED}"
        ]
        assert night.card()["description"].endswith(
            f"### Backup\n- {REFUSED}; the next run tries again"
        )

    def test_it_stands_beside_what_the_night_rotated_and_undoes_none_of_it(self):
        night = Night()
        night.backup = FakeBackup(REFUSED)
        assert night() == 0
        assert state_of(night.bao, LEAF).stamps["token"] == TODAY.isoformat()
        (digest,) = night.telegram.messages
        assert "Rotated 2:" in digest and REFUSED in digest

    def test_the_next_night_s_takes_it_off_the_card(self):
        night = Night(world(due=()))
        night.backup = FakeBackup(REFUSED)
        night()
        night.backup = FakeBackup()
        night(now=NOW + DAY)
        issue = night.card()
        assert issue["description"].endswith("Nothing is open.")
        assert issue["comments"][-1].startswith("2026-10-06: 0 new, 1 resolved.")

    def test_on_a_night_that_found_the_lock_held_it_is_added_to_the_open_card(self):
        bao = world(due=())
        bao.leaves[STRAY] = {"data": {"x": "SECRET-stray"}, "meta": dict(NOT_ANNOTATED)}
        night = Night(bao)
        night()
        before = night.card()["description"]
        assert f"`{STRAY}`" in before
        locked(bao)
        night.backup = FakeBackup(REFUSED)
        assert night(now=NOW + DAY) == 0
        issue = night.card()
        item = f"{REFUSED}; the next run tries again"
        assert issue["description"] == f"{before}\n\n### Backup\n- {item}"
        assert issue["comments"] == [f"2026-10-06: 1 new, 0 resolved.\n\nNew:\n- {item}"]
        lock_message, message = night.telegram.messages[-2:]
        assert "it ran nothing tonight" in lock_message
        assert message == f"The backup failed, and the next run takes it again:\n• {REFUSED}"
        # The next night that has a list writes the card from it.
        bao.leaves[LOCK_LEAF]["data"] = {}
        night.backup = FakeBackup()
        night(now=NOW + 2 * DAY)
        assert night.card()["description"] == before.replace("2026-10-05", "2026-10-07")

    def test_on_such_a_night_with_no_card_open_it_makes_one(self):
        night = Night(locked(world()))
        night.backup = FakeBackup(REFUSED)
        assert night() == 0
        assert REFUSED in night.card()["description"]

    def test_on_such_a_night_a_backup_that_succeeds_leaves_the_card_alone(self):
        night = Night(locked(world()))
        night()
        assert night.youtrack.requests == [] and len(night.telegram.messages) == 1
