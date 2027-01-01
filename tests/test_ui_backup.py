"""The backup in `secret-rotator ui` (design §7): it follows each plan that has ended, done, rolled
back or cancelled, whose box shows the outcome at once and that the backup runs; until it ends no
plan starts or goes on and the app does not quit; a failed attempt has none, its Retry and its Abort
there at once; a plan tried here that quitting leaves failed or in flight has its backup first; and
one that failed stays on the screen until it is closed, and is in Telegram."""

from fake_backup import BOTH, REFUSED, FakeBackup
from plans import LEAF, client, flight_of, state_of
from sim import Cue, Held
from test_listing import PAT
from test_ui import FAILED, IN_FLIGHT, SIZE, app_of, in_box, info, select, settled, until, world
from test_wizard import (
    HOOK_ID,
    SEAL_ID,
    TOKEN,
    VENDOR,
    asked,
    at_credential,
    bar_text,
    go,
    labels,
    phase,
    specs,
    submit,
)
from test_wizard_failure import abort, failed, vendor_run
from textual.widgets import Static

from secret_rotator.contract import LOCK_LEAF
from secret_rotator.lock import Lock
from secret_rotator.ui.app import NEXT_RUN, NOT_BACKED_UP, QUITS
from secret_rotator.ui.item import Phase
from secret_rotator.ui.run import COMMAND
from secret_rotator.ui.widgets import ConfirmModal, DetailsModal, Notice, StatusBar

ROLLOUT = "roll out app/deployment/app"
RUNS = " · the backup runs"


def held_backup(*failed):
    """A backup that waits on its cue."""
    cue = Cue()
    return cue, FakeBackup(*failed, cue=cue)


def status(app):
    return app.query_one("#status", StatusBar).content.plain


def notice(app, rid):
    return app.box(rid).area.of(Notice)[0].content.plain.splitlines()


def details_text(app):
    return app.screen.query_one(".details-body Static", Static).content.plain


async def backing_up(pilot, app, cue):
    await until(pilot, lambda: cue.holding.is_set() and app.backs_up())
    await pilot.pause(0.05)


async def confirmed(pilot, app, rid):
    """The box's plan of one confirm run to its end."""
    await select(pilot, app, rid)
    await go(pilot, app)
    if rid == HOOK_ID:
        await until(pilot, lambda: phase(app, rid) is Phase.WAITING and in_box(app))
        await pilot.press("enter")


async def to_the_revoke(pilot, app):
    await at_credential(pilot, app, VENDOR)
    await pilot.press(*TOKEN)
    await submit(pilot, app)
    await until(
        pilot,
        lambda: phase(app, VENDOR) is Phase.WAITING and app.items[VENDOR].screen.index == 2,
    )


async def closed(pilot, app):
    """The dialog of a failed backup, read and closed: its title and its text."""
    await until(pilot, lambda: isinstance(app.screen, DetailsModal) and app.focused is not None)
    shown = app.screen.title_text, details_text(app)
    await pilot.press("enter")
    return shown


# --- a plan that has ended ------------------------------------------------------------------


async def test_a_done_box_says_so_at_once_and_leaves_once_its_backup_has_ended():
    cue, backup = held_backup()
    bao = world()
    app = app_of(bao, backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await confirmed(pilot, app, HOOK_ID)
        await backing_up(pilot, app, cue)
        assert phase(app, HOOK_ID) is Phase.DONE and bao.data(LOCK_LEAF) == {}
        assert info(app, HOOK_ID).plain == "done" + RUNS
        assert status(app).endswith("│ the backup runs")
        await settled(pilot)  # longer than a done box lingers
        assert HOOK_ID in app.order and app.done_count == 0
        cue.go()
        await until(pilot, lambda: HOOK_ID not in app.order)
        assert backup.taken == 1 and app.done_count == 1
        assert "backup" not in status(app)


async def test_until_it_ends_no_plan_starts_or_goes_on_and_each_box_says_why():
    cue, backup = held_backup()
    app = app_of(world(), backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await confirmed(pilot, app, HOOK_ID)
        await backing_up(pilot, app, cue)
        for rid, verbs, why in (
            (f"{PAT}#token", {"start"}, "cannot start a rotation while the backup runs"),
            (SEAL_ID, {"done"}, "cannot mark it done while the backup runs"),
            (FAILED, {"retry", "abort"}, "cannot retry or abort while the backup runs"),
            (IN_FLIGHT, {"resume", "abort"}, "cannot resume or abort while the backup runs"),
        ):
            await select(pilot, app, rid)
            shown = specs(app, rid)
            assert {a for a, spec in shown.items() if not spec.enabled} == verbs, rid
            assert bar_text(app, rid, "reason") == why
        item = app.items[f"{PAT}#token"]
        app.start(item)  # a key's way in, past the disabled button
        app.retry(app.items[FAILED])
        assert item.phase is Phase.DUE and phase(app, FAILED) is Phase.FAILED
        cue.go()
        await until(pilot, lambda: HOOK_ID not in app.order)
        await select(pilot, app, f"{PAT}#token")
        assert specs(app, f"{PAT}#token")["start"].enabled


async def test_an_external_key_marked_done_has_one_too():
    backup = FakeBackup()
    app = app_of(world(), backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await confirmed(pilot, app, SEAL_ID)
        await until(pilot, lambda: SEAL_ID not in app.order)
    assert backup.taken == 1


async def test_a_rolled_back_box_is_due_again_once_its_backup_has_ended():
    step, (cue, backup) = Cue(), held_backup()
    bao, app, _ = vendor_run(Held("rollout", ROLLOUT, cue=step), backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await failed(pilot, app, step)
        assert backup.taken == 0  # a failed attempt has not ended
        await abort(pilot, app)
        await pilot.press("y")
        await backing_up(pilot, app, cue)
        assert phase(app, VENDOR) is Phase.ROLLED_BACK and flight_of(bao, LEAF) is None
        assert info(app, VENDOR).plain == "rolled back" + RUNS
        cue.go()
        await until(pilot, lambda: phase(app, VENDOR) is Phase.DUE)
        await until(pilot, lambda: labels(app, VENDOR) == ["Start"])
        assert specs(app, VENDOR)["start"].enabled
        assert notice(app, VENDOR) == BOTH
    assert backup.taken == 1


async def test_a_cancelled_box_is_due_at_once_and_starts_again_once_its_backup_has_ended():
    cue, backup = held_backup()
    _, app, _ = vendor_run(backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await at_credential(pilot, app, VENDOR)
        await abort(pilot, app)
        await pilot.press("y")
        await backing_up(pilot, app, cue)
        assert phase(app, VENDOR) is Phase.DUE
        assert info(app, VENDOR).plain.endswith(RUNS)
        assert not specs(app, VENDOR)["start"].enabled
        why = "cannot start a rotation while the backup runs"
        assert bar_text(app, VENDOR, "reason") == why
        cue.go()
        await until(pilot, lambda: specs(app, VENDOR)["start"].enabled)
        assert RUNS not in info(app, VENDOR).plain


async def test_a_failed_attempt_offers_its_retry_and_its_abort_at_once_and_has_no_backup():
    step = Cue()
    backup = FakeBackup()
    _, app, _ = vendor_run(Held("rollout", ROLLOUT, cue=step), backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await failed(pilot, app, step)
        shown = specs(app, VENDOR)
        assert shown["retry"].enabled and shown["abort"].enabled
        await pilot.press("enter")  # Retry
        await until(pilot, lambda: step.holding.is_set())
        step.go()
        await until(pilot, lambda: phase(app, VENDOR) is Phase.WAITING and in_box(app))
        assert backup.taken == 0
        await pilot.press("enter")  # the revoke's Done
        await until(pilot, lambda: VENDOR not in app.order)
    assert backup.taken == 1


async def test_a_plan_whose_lock_another_holds_was_not_tried_and_has_none():
    backup = FakeBackup()
    bao, app, _ = vendor_run(backup=backup)
    Lock(client(bao), "run x on c1, pid 1").take("a plan")
    async with app.run_test(size=SIZE) as pilot:
        await select(pilot, app, VENDOR)
        await go(pilot, app)
        await asked(pilot, app)
        await pilot.press("n")
        await until(pilot, lambda: app.active is None and phase(app, VENDOR) is Phase.DUE)
        await pilot.press("q")
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 0


# --- quitting ---------------------------------------------------------------------------------


async def test_quitting_while_it_runs_asks_nothing_and_waits_for_it():
    cue, backup = held_backup()
    app = app_of(world(), backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await confirmed(pilot, app, HOOK_ID)
        await backing_up(pilot, app, cue)
        await pilot.press("q")
        await pilot.press("ctrl+q")
        await settled(pilot)
        assert app.return_code is None and not isinstance(app.screen, ConfirmModal)
        assert status(app).endswith(f"│ {QUITS}")
        cue.go()
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 1


async def test_a_plan_left_failed_by_quitting_has_its_backup_first():
    step, (cue, backup) = Cue(), held_backup()
    bao, app, _ = vendor_run(Held("rollout", ROLLOUT, cue=step), backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await failed(pilot, app, step)
        await pilot.press("q")
        await backing_up(pilot, app, cue)
        assert app.return_code is None and status(app).endswith(QUITS)
        assert info(app, VENDOR).plain.endswith(f"failed at step 2 of 3 · {ROLLOUT}{RUNS}")
        shown = specs(app, VENDOR)
        assert not shown["retry"].enabled and not shown["abort"].enabled
        cue.go()
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 1 and state_of(bao, LEAF).status == "failed"


async def test_a_plan_left_in_flight_by_quitting_has_its_backup_first():
    cue, backup = held_backup()
    bao, app, _ = vendor_run(backup=backup)
    async with app.run_test(size=SIZE) as pilot:
        await to_the_revoke(pilot, app)
        await pilot.press("escape")
        await pilot.press("q")
        await backing_up(pilot, app, cue)
        assert app.return_code is None and bao.data(LOCK_LEAF) == {}
        assert info(app, VENDOR).plain.startswith("in flight · ")
        assert info(app, VENDOR).plain.endswith(RUNS)
        cue.go()
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 1 and flight_of(bao, LEAF).step.startswith("operator.confirm:")


async def test_a_plan_an_earlier_session_left_has_had_its_own():
    backup = FakeBackup()
    app = app_of(world(), backup=backup)  # lists one failed and one in flight
    async with app.run_test(size=SIZE) as pilot:
        await settled(pilot)
        await pilot.press("q")
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 0


# --- one that failed ----------------------------------------------------------------------------


async def test_one_that_failed_stays_on_the_screen_until_it_is_closed_and_is_told():
    told = []
    bao = world()
    app = app_of(bao, backup=FakeBackup(REFUSED), notify=told.append)
    async with app.run_test(size=SIZE) as pilot:
        await confirmed(pilot, app, HOOK_ID)
        await until(pilot, lambda: isinstance(app.screen, DetailsModal))
        await settled(pilot)
        assert HOOK_ID in app.order and phase(app, HOOK_ID) is Phase.DONE
        assert await closed(pilot, app) == (NOT_BACKED_UP, f"{REFUSED}\n\n{NEXT_RUN}")
        await until(pilot, lambda: HOOK_ID not in app.order)  # done all the same
        assert app.return_code is None
    assert told == [
        f"In `{COMMAND}`: The backup failed, and the next run takes it again:\n• {REFUSED}"
    ]


async def test_one_that_failed_while_quitting_is_read_before_the_app_exits():
    step = Cue()
    _, app, _ = vendor_run(
        Held("rollout", ROLLOUT, cue=step), backup=(backup := FakeBackup(REFUSED))
    )
    async with app.run_test(size=SIZE) as pilot:
        await failed(pilot, app, step)
        await pilot.press("q")
        await until(pilot, lambda: isinstance(app.screen, DetailsModal))
        assert app.return_code is None
        await closed(pilot, app)
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 1


async def test_ctrl_q_over_that_dialog_quits_and_takes_no_second_one():
    step = Cue()
    _, app, _ = vendor_run(
        Held("rollout", ROLLOUT, cue=step), backup=(backup := FakeBackup(REFUSED))
    )
    async with app.run_test(size=SIZE) as pilot:
        await failed(pilot, app, step)
        await pilot.press("q")
        await until(pilot, lambda: isinstance(app.screen, DetailsModal))
        await pilot.press("ctrl+q")
        await until(pilot, lambda: app.return_code == 0)
    assert backup.taken == 1
