"""How long the rotator keeps trying a system that is gone for a moment (design §4.5): OpenBao while
its address moves to another node or its lead does, and a host's sshd. What may be tried again is
the client's to say (OpenBao.call, Ssh), since only it knows what a request that failed has done."""

import time
from collections.abc import Callable

BOUND = 15  # seconds from the first failure, in which a request is tried again
PAUSE = 1  # seconds before each try

clock: Callable[[], float] = time.monotonic
sleep: Callable[[float], None] = time.sleep


def unsaid(line: str) -> None:
    """Says nothing: the UI owns the terminal."""


# What prints a line of the run. The command line sets it (cli.main).
say: Callable[[str], None] = unsaid


class Patience:
    """One client's patience with its system. Once the system has been gone for BOUND, each request
    is tried once until one is answered: a plan waits for a system that is down once, and not at
    each of its requests. What was tried again is one line of the run, in the words of the first
    failure, which hold no secret."""

    def __init__(self):
        self._reset()

    def _reset(self) -> None:
        self._since: float | None = None  # when the system was first found gone
        self._why = ""
        self._tries = 1
        self._given_up = False

    def again(self, why: object) -> bool:
        """Whether what failed for why is to be tried again now: the pause before it is over."""
        if self._since is None:
            self._since, self._why = clock(), str(why)
        gone = clock() - self._since
        if not self._given_up and gone >= BOUND:
            self._given_up = True
            say(f"tried again: {self._why}: given up after {gone:.1f} s, at try {self._tries}")
        if self._given_up:
            return False
        sleep(PAUSE)
        self._tries += 1
        return True

    def answered(self) -> None:
        """The system answered, whatever it said."""
        if self._since is not None and not self._given_up:
            gone = clock() - self._since
            say(f"tried again: {self._why}: answered after {gone:.1f} s, at try {self._tries}")
        self._reset()
