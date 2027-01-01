"""The plan model of design §4.1–§4.5: the one Step ABC every step type implements, the context a
step runs in, and the events its run reaches a renderer by."""

import abc
import datetime
import traceback
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from secret_rotator.exchange import RequestFailed
from secret_rotator.openbao import OpenBao
from secret_rotator.state import LeftUp, State


class Actor(StrEnum):
    TOOL = "tool"
    OPERATOR = "operator"


class Action(StrEnum):
    """What a line of the run is: a step run, an undo, or an activator re-run by a rollback."""

    RUN = "run"
    UNDO = "undo"
    RERUN = "rerun"


class Pace(Protocol):
    """The clock a step that waits reads and the sleep it waits by: a client's, so a test's fake
    paces both."""

    def clock(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...


class StepFailed(Exception):
    """A step's own failure: error is one sentence, technical the detail behind it. landed False:
    what the step does is known never to have taken effect (Step.no_undo)."""

    def __init__(self, error: str, technical: str = "", *, landed: bool = True):
        super().__init__(error)
        self.error = error
        self.technical = technical
        self.landed = landed


def failure(e: Exception) -> tuple[str, str]:
    """A failure's one sentence and its technical detail. A RequestFailed names its request, and a
    transport error as such."""
    technical = "".join(traceback.format_exception(e))
    if isinstance(e, StepFailed):
        return e.error, e.technical or technical
    if isinstance(e, RequestFailed):
        return str(e), technical
    return f"{type(e).__name__}: {e}", technical


class NoAnswer(StepFailed):
    """What a step acts on did not answer (Step.unanswered): what the steps on a VM that may be off
    act on, within the bound of the plan's vm.start (vmsteps), or a system a step asks before it
    acts. Nothing it waited for ran: it did not land."""

    def __init__(self, error: str):
        super().__init__(error, landed=False)


def not_landed(e: Exception) -> StepFailed:
    """The failure e, its sentence and detail kept, as one of a step that did not land."""
    error, technical = failure(e)
    return StepFailed(error, technical, landed=False)


class Context(Protocol):
    """What a running step gets from the executor."""

    bao: OpenBao
    state: State  # the run state, which kv.stamp writes
    now: datetime.datetime  # UTC
    left_up: Mapping[str, LeftUp]  # the VMs earlier plans started and could not shut down
    # The step's VMs (Step.vms) the executor could not get up for an undo that skips them
    # (Step.undo_skips), each with why.
    down: Mapping[str, str]

    def progress(self, detail: str) -> None:
        """A live detail of the running step: `1/2 Ready`."""

    def stage(self, name: str, value: str) -> None:
        """Puts a value in the plan's staging leaf before anything uses it (design §4.5)."""

    def staged(self, name: str) -> str | None:
        """A value staged by this plan, also before an exit or a crash; None if none was."""

    def ask(self, request: object) -> dict[str, str]:
        """The operator's answer to an operator step's request, from the renderer. When the
        operator aborts or exits instead, the step is left there and the executor takes over."""


def wait(
    pace: Pace,
    ctx: Context,
    bound: int,
    poll: int,
    why_not: Callable[[], str | None],
    what: str,
    *,
    failed: Callable[[str], StepFailed] = StepFailed,
    steady: int = 0,
) -> None:
    """Polls why_not() until it answers None, each answer a progress detail; with steady, until it
    has answered nothing but None for that many seconds, counted anew after each other answer.
    failed, a StepFailed by default, once the bound (seconds) has passed: `<what> within <n> min:
    <why_not's last answer that was not None>`."""
    deadline = pace.clock() + bound
    since = last = None
    while True:
        why = why_not()
        now = pace.clock()
        if why is not None:
            since, last = None, why
        else:
            since = now if since is None else since
            if now - since >= steady:
                return
            why = f"it answers, waiting until it has for {steady} s without a break"
        if now >= deadline:
            raise failed(f"{what} within {bound // 60} min: {last or why}")
        ctx.progress(why)
        pace.sleep(poll)


def value_name(key: str) -> str:
    """The staging name of the new value of a plan's data key."""
    return f"value:{key}"


def expiry_name(key: str) -> str:
    """The staging name of the ISO date the new credential of a plan's data key expires, which
    kv.stamp writes as the key's expires_at."""
    return f"expires-at:{key}"


class Step(abc.ABC):
    """One unit of work with one target (design R48). The class attributes are its type's
    defaults; an instance may override them, as an operator step whose action cannot be undone
    declares itself mutating."""

    type: str
    actor = Actor.TOOL
    silent = False  # no screen of its own (design §7.4)
    mutates = False  # changes something outside the executor (design §4.5)
    # Its undo is re-running it after the real undos: an eso.sync, a k8s.rollout (design §4.5).
    activator = False
    # A rollback undoes the step the plan stopped at too, landed or not: an undo must leave a step
    # that did not land as it is.
    undo: Callable[[Context], str | None] | None = None
    # Why a mutating step without an undo cannot be taken back, shown when Abort is refused. Abort
    # is refused once such a step ran, a failed run included, unless every run of it failed with a
    # StepFailed with landed False. A step raises that only where what it does is known never to
    # have taken effect, and its docstring names those failures. A step that did not land counts
    # as not having run: nothing of it is undone or re-run, and only the steps before it gate
    # Abort (design §4.5).
    no_undo = ""
    # The VMs that may be off, by their PVE names, in which what the step acts on runs (vmsteps):
    # the plan starts with a vm.start of each, and the executor has each up whenever the step or
    # its undo runs.
    vms: tuple[str, ...] = ()
    # It logs in to a host over SSH as ansible, by the key file every such login names: in its
    # plan, the executor has that file hold the key its leaf holds (ansiblekey).
    logs_in = False
    # Seconds it takes, shown rounded to the minute: 0 unless its type knows better (design R34,
    # §4.5); an instance may override it.
    estimate = 0

    def __init__(self, id: str, title: str, *, estimate: int | None = None):
        self.id = id  # stable across rebuilds of the same plan
        self.title = title  # plain words
        if estimate is not None:
            self.estimate = estimate

    def __repr__(self) -> str:
        return f"<{self.type} {self.id}>"

    def unanswered(self, bao: OpenBao) -> str | None:
        """Why what the step acts on does not answer; None when it answers or is no system that may
        not. The nightly run asks it before it starts the plan, and skips the plan for the night on
        an answer; of a step on VMs that may be off (vms), the plan's vm.start of each asks it
        instead, once it has that VM up. A system that answers and refuses is no reason: the step
        fails on it."""
        return None

    def undo_skips(self, ctx: Context) -> bool:
        """Whether its undo, run now, skips a host that does not answer and finishes on the others.
        Such an undo also runs when the executor cannot get one of the step's VMs (vms) up: that VM
        is staged as absent and named in ctx.down. Any other undo fails there."""
        return False

    @abc.abstractmethod
    def run(self, ctx: Context) -> str | None:
        """Does the step and returns the detail of its finished line. Raises to fail; a Retry
        runs it again, so it must be idempotent."""


def label(step: Step, action: Action) -> str:
    """A line's words: the step's title, marked as an undo or a re-run by a rollback."""
    return {Action.RUN: "", Action.UNDO: "undo: ", Action.RERUN: "again: "}[action] + step.title


@dataclass(frozen=True)
class Started:
    step: Step
    action: Action = Action.RUN


@dataclass(frozen=True)
class Progress:
    step: Step
    action: Action
    detail: str


@dataclass(frozen=True)
class Finished:
    step: Step
    action: Action
    ok: bool
    detail: str = ""
    error: str = ""  # one sentence, shown under a failed line
    technical: str = ""  # the stack trace, the API response: Details


@dataclass(frozen=True)
class Skipped:
    step: Step
    reason: str


Event = Started | Progress | Finished | Skipped
