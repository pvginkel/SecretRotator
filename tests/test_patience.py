"""A system that is gone for a few seconds (design §4.5), seen from a whole nightly run, from the
lock and from OpenBao's client: what got no connection is sent again, and so is what may be sent
twice; a write that may have landed is not, and the lock's own finds out. A system that stays down
fails within the bound, with the reason it gives, and one line says what was tried again. SSH's
logins are in test_sshsteps.py and test_vmsteps.py."""

import http.client
import json
import ssl
import urllib.error
import urllib.parse

import pytest
from fake_backup import BOTH, backed_up
from fake_cluster import FakeCluster
from fake_telegram import FakeTelegram
from fake_youtrack import FakeYouTrack
from plans import LEAF, client, fake, lock, put_state, state_of
from test_cli import ENV, switches
from test_nightly import TRELLO, WEBHOOK
from test_nightly import world as nightly_world

from secret_rotator import cli
from secret_rotator.contract import LOCK_LEAF
from secret_rotator.lock import LockError, LockHeld
from secret_rotator.openbao import OpenBaoError
from secret_rotator.patience import BOUND, PAUSE
from secret_rotator.telegram import Telegram
from secret_rotator.youtrack import YouTrack

REFUSED = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
NO_ROUTE = urllib.error.URLError(OSError(113, "No route to host"))
RESET = ConnectionResetError(104, "Connection reset by peer")
CLOSED = http.client.RemoteDisconnected("Remote end closed connection without response")
WIFI = "kv/data/shared/wifi"
FOR_GOOD = 10_000


class Gap:
    """An opener before the fake OpenBao, which is gone for that many seconds from the first request
    that starts picks by its method, path and data. That one fails with first, once the fake has
    taken it where it lands; every later one with then."""

    def __init__(self, bao, gone, seconds, starts, *, first=REFUSED, lands=False, then=REFUSED):
        self.bao, self.gone, self.seconds, self.starts = bao, gone, seconds, starts
        self.first, self.lands, self.then = first, lands, then
        self.ends = None
        self.sent = []  # (method, path) of every request, those in the gap included

    def __call__(self, req):
        method = req.get_method()
        path = urllib.parse.unquote(urllib.parse.urlsplit(req.full_url).path)[len("/v1/") :]
        data = json.loads(req.data).get("data") if req.data else None
        self.sent.append((method, path))
        if self.ends is None and self.starts(method, path, data):
            self.ends = self.gone.now + self.seconds
            if self.lands:
                self.bao(req)
            raise self.first
        if self.ends is not None and self.gone.now < self.ends:
            raise self.then
        return self.bao(req)


def login(method, path, data):
    return path == "auth/approle/login"


def audit_read(method, path, data):
    return (method, path) == ("GET", f"kv/metadata/{LEAF}")


def step_write(method, path, data):
    return method != "GET" and path == f"kv/data/{LEAF}"


def taking(method, path, data):
    return (method, path) == ("POST", f"kv/data/{LOCK_LEAF}") and bool(data)


def releasing(method, path, data):
    return (method, path) == ("POST", f"kv/data/{LOCK_LEAF}") and data == {}


class TestANightlyRun:
    """One due leaf, live, through the command line."""

    def run(self, gone, seconds, starts, **how):
        bao = nightly_world(due=(LEAF,))
        for leaf, key in ((TRELLO, "bearer-token"), (WEBHOOK, "token")):
            put_state(bao, leaf, stamps={key: "2999-01-01"})
        self.telegram, self.lines = FakeTelegram(), []
        self.gap = Gap(bao, gone, seconds, starts, **how)
        began = gone.now
        code = cli.main(
            ["run"],
            opener=self.gap,
            out=self.lines.append,
            environ=ENV,
            kube=FakeCluster().kube,
            backup=backed_up,
            switches=switches(),
            youtrack=lambda token: YouTrack(token, opener=FakeYouTrack()),
            telegram=lambda token, chat: Telegram(token, chat, opener=self.telegram),
            source=lambda: "commit 0",
        )
        self.took = gone.now - began
        return code, bao

    def again(self):
        return [line for line in self.lines if line.startswith("tried again: ")]

    @pytest.mark.parametrize(
        ("starts", "how"),
        [
            (login, {}),
            (login, {"first": RESET}),
            (login, {"first": CLOSED, "lands": True}),
            (audit_read, {"then": NO_ROUTE}),
            (audit_read, {"first": RESET}),
            (audit_read, {"first": http.client.IncompleteRead(b"{")}),
            (audit_read, {"first": urllib.error.URLError(ssl.SSLEOFError(8, "EOF occurred"))}),
            (step_write, {}),
            (taking, {}),
            (taking, {"first": RESET}),
            (taking, {"first": RESET, "lands": True}),
            (releasing, {}),
            (releasing, {"first": RESET}),
            (releasing, {"first": RESET, "lands": True}),
        ],
    )
    def test_a_gap_of_a_few_seconds_changes_nothing_but_a_line_that_says_so(
        self, gone, starts, how
    ):
        code, bao = self.run(gone, 4, starts, **how)
        log = "\n".join(line for line in self.lines if line not in self.again())
        assert code == 0 and not any(bad in log for bad in ("✗", "error", "the lock")), log
        assert "token" in state_of(bao, LEAF).stamps and bao.data(LOCK_LEAF) == {}
        assert "Rotated 1:" in self.telegram.messages[-1]
        assert [line for line in self.lines if line.startswith("backup: ")] == BOTH
        assert self.again() and all(": answered after " in line for line in self.again())
        assert "SECRET" not in "".join(self.lines) and 4 <= self.took < BOUND

    def test_one_that_stays_down_ends_the_run_within_the_bound_with_its_reason(self, gone):
        code, _ = self.run(gone, FOR_GOOD, login)
        assert code == 1
        why = "POST auth/approle/login: transport error: [Errno 111] Connection refused"
        assert self.lines[1:] == [
            f"tried again: {why}: given up after {BOUND}.0 s, at try {BOUND // PAUSE + 1}",
            f"error: {why}",
        ]
        assert self.took == BOUND

    def test_a_plan_waits_once_for_one_that_stays_down_and_not_at_each_of_its_requests(self, gone):
        self.run(gone, FOR_GOOD, step_write)
        assert self.took == BOUND
        (line,) = self.again()
        assert ": given up after " in line


class TestTheLock:
    """A write of the lock whose outcome is not known."""

    def held(self, gone, starts, seconds=4, **how):
        bao = fake()
        mine = lock(bao)
        mine.bao.open = Gap(bao, gone, seconds, starts, **how)
        return bao, mine

    def test_a_release_that_landed_is_no_broken_lock_when_another_plan_took_it_since(self, gone):
        bao, mine = self.held(gone, releasing, 0, first=RESET, lands=True)
        mine.take("mine")
        gap, taken = mine.bao.open, []

        def taken_since(req):
            try:
                return gap(req)
            except ConnectionResetError:
                lock(bao, "the other one").take("theirs")
                taken.append(True)
                raise

        mine.bao.open = taken_since
        mine.release()
        assert taken and bao.data(LOCK_LEAF)["holder"] == "the other one"

    def test_a_take_that_another_won_while_its_answer_was_lost_names_the_winner(self, gone):
        bao, mine = self.held(gone, taking, 0, first=RESET)
        gap = mine.bao.open

        def won(req):
            try:
                return gap(req)
            except ConnectionResetError:
                lock(bao, "the other one").take("theirs")
                raise

        mine.bao.open = won
        with pytest.raises(LockHeld, match="the other one"):
            mine.take("mine")
        assert mine.version is None

    def test_a_node_that_lags_behind_the_write_is_asked_again(self, gone):
        """A node without the lead answers a read from its own copy."""
        bao, mine = self.held(gone, releasing, 0, first=RESET, lands=True)
        mine.take("mine")
        gap, stale = mine.bao.open, []

        def lagging(req):
            if req.full_url.endswith(f"{LOCK_LEAF}?version=2") and len(stale) < 2:
                stale.append(True)
                return bao.answer(404, {"errors": []})
            return gap(req)

        mine.bao.open = lagging
        mine.release()
        assert len(stale) == 2 and bao.data(LOCK_LEAF) == {} and bao.version(LOCK_LEAF) == 2

    def test_a_write_that_keeps_failing_is_given_up_within_the_bound(self, gone):
        bao, mine = self.held(gone, lambda *_: False)
        mine.take("mine")
        bao.refuse["POST", f"kv/data/{LOCK_LEAF}"] = 500
        began = gone.now
        with pytest.raises(OpenBaoError, match="HTTP 500"):
            mine.release()
        assert gone.now - began == BOUND

    def test_a_refused_release_is_not_made_again(self, gone):
        bao, mine = self.held(gone, lambda *_: False)
        mine.take("mine")
        other = lock(bao, "the operator")
        other.break_held(other.holder())
        began = gone.now
        with pytest.raises(LockError, match="broken while this plan held it; now: free"):
            mine.release()
        assert gone.now == began


class TestOneRequest:
    def sent(self, gone, ask, first, seconds=4, lands=False):
        """How often the request was sent, and what it raised."""
        bao = fake()
        c = client(bao)
        c.open = Gap(bao, gone, seconds, lambda *_: True, first=first, lands=lands)
        try:
            ask(c)
        except OpenBaoError as e:
            return len(c.open.sent), str(e)
        return len(c.open.sent), None

    @staticmethod
    def write(c):
        c.write("shared/wifi", {"password": "SECRET"})

    @staticmethod
    def read(c):
        c.read("shared/wifi")

    @pytest.mark.parametrize("lands", [True, False])
    @pytest.mark.parametrize(
        "first",
        [RESET, CLOSED, http.client.IncompleteRead(b"{"), urllib.error.URLError(RESET)],
        ids=["reset", "closed", "cut-short", "reset-in-the-request"],
    )
    def test_a_write_that_was_cut_off_is_sent_once(self, gone, first, lands):
        began = gone.now
        tries, error = self.sent(gone, self.write, first, lands=lands)
        assert tries == 1 and error.startswith(f"POST {WIFI}: transport error: ")
        assert gone.now == began and gone.said == []

    @pytest.mark.parametrize("ask", ["read", "write"])
    @pytest.mark.parametrize(
        "first",
        [
            TimeoutError("timed out"),
            urllib.error.URLError(TimeoutError("timed out")),
            urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed")),
        ],
        ids=["no-answer", "no-connection", "certificate"],
    )
    def test_one_that_waited_its_time_out_or_met_another_system_is_sent_once(
        self, gone, ask, first
    ):
        began = gone.now
        assert self.sent(gone, getattr(self, ask), first)[0] == 1 and gone.now == began

    @pytest.mark.parametrize(
        ("ask", "status", "said", "again"),
        [
            ("read", 500, "internal error", True),
            ("read", 503, "Vault is sealed", True),
            ("read", 307, "", True),
            ("read", 403, "permission denied", False),
            ("write", 500, "local node not active but active cluster node not found", True),
            ("write", 503, "Vault is sealed", True),
            ("write", 500, "internal error", False),
            ("write", 500, "context canceled", False),
            ("write", 503, "no active Vault instance found", False),
            ("write", 307, "", False),
            ("write", 400, "check-and-set parameter did not match the current version", False),
        ],
    )
    def test_what_a_node_answers_while_the_lead_moves(self, gone, ask, status, said, again):
        bao = fake()
        c = client(bao)
        answers = [status]

        def moving(req):
            if answers:
                return bao.answer(answers.pop(), {"errors": [said]})
            return bao(req)

        c.open = moving
        if not again:
            with pytest.raises(OpenBaoError, match=f"HTTP {status}"):
                getattr(self, ask)(c)
            assert gone.said == []
            return
        getattr(self, ask)(c)
        (line,) = gone.said
        assert f": HTTP {status}" in line and line.endswith("answered after 1.0 s, at try 2")

    def test_the_next_gap_is_waited_out_too_after_one_that_was_given_up(self, gone):
        bao = fake()
        c = client(bao)
        c.open = Gap(bao, gone, 20, lambda *_: True)
        with pytest.raises(OpenBaoError):
            self.read(c)
        gone.now += 10
        self.read(c)
        c.open = Gap(bao, gone, 4, lambda *_: True)
        self.read(c)
        assert [line.split(": ")[-1].split(" after")[0] for line in gone.said] == [
            "given up",
            "answered",
        ]


def test_the_screen_says_nothing_of_it(monkeypatch):
    seen = []
    monkeypatch.setattr(cli.ui, "main", lambda *args, **kwargs: seen.append(cli.patience.say) or 0)
    cli.main(
        ["ui"],
        opener=nightly_world(),
        out=lambda line: None,
        environ=ENV,
        kube=FakeCluster().kube,
        backup=backed_up,
        switches=switches(),
    )
    assert seen == [cli.patience.unsaid]
