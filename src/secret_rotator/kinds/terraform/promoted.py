"""The keeper commit of a stage that only a promotion moves (design §3.7). Its Application follows a
branch of its own, which holds what production runs, while main holds what waits for a promotion.
The commit is made over that branch's tip, so nothing that waits goes to production with it. main
has it before the branch moves to it, so at no moment does the branch have a commit that main lacks,
also where the rotator stops between the two."""

from collections.abc import Callable
from dataclasses import dataclass

from secret_rotator.github import GitHub, GitHubError
from secret_rotator.githubsteps import CONFLICT_TRIES, SIGNATURE
from secret_rotator.kinds.terraform import keepers
from secret_rotator.model import StepFailed, failure, not_landed

# What GitHub answers a move of a branch that is no longer where it was read: 422, and 409 by its
# documentation.
MOVED = (409, 422)


@dataclass(frozen=True)
class Promoted:
    """A stage's keeper file on the two branches of its deploy repo."""

    github: GitHub
    repo: str
    file: str
    branch: str  # the one a promotion moves, which production runs
    main: str  # the one a promotion takes its commits from

    def rotate(self, name: str, value: str, progress: Callable[[str], None]) -> str:
        """Commits the keeper's new value over the branch's tip, as `rotate <name>
        (secret-rotator)`, brings the commit into main and then moves the branch to it; the commit's
        SHA. Where both are at one commit, main moves to the new one itself. Where main is ahead, it
        moves to a merge of its own tip and the commit, whose files are its tip's with the keeper at
        the newer of the two values.

        Neither is moved by force. Where somebody else moved one meanwhile, both are read again and
        the commit is made anew, CONFLICT_TRIES times in all; a promotion that took the commit along
        from main has landed it.

        Every failure before main has the commit reports that it did not land, a move of main that
        GitHub refused included; one whose answer is lost counts as landed."""
        ours: list[str] = []  # the commits main has, one of each try that got that far
        lost = False  # whether the answer to a move of main was
        try:
            for _ in range(CONFLICT_TRIES):
                tip = self.github.tip(self.repo, self.branch)
                ahead = self.github.tip(self.repo, self.main)
                for sha in ours:
                    if self.github.compare(self.repo, sha, tip) in ("identical", "ahead"):
                        return sha
                commit, merge = self._make(name, value, tip, ahead)
                try:
                    self.github.move(self.repo, self.main, merge)
                except GitHubError as e:
                    lost = not e.refused
                    if not self._overtaken(e, self.main, ahead):
                        raise
                    progress(f"{self.main} moved meanwhile: reading it again")
                    continue
                ours.append(commit)
                try:
                    self.github.move(self.repo, self.branch, commit)
                except GitHubError as e:
                    if not self._overtaken(e, self.branch, tip):
                        raise
                    progress(f"{self.branch} moved meanwhile: reading it again")
                    continue
                return commit
            raise StepFailed(
                f"{self.main} or {self.branch} of {self.repo} moved under each of {CONFLICT_TRIES} "
                f"tries"
            )
        except Exception as e:
            if ours:
                error, technical = failure(e)
                raise StepFailed(
                    f"{self.repo}: {self.main} has the commit {ours[-1][:7]}, which "
                    f"{self.branch} was not seen to take: {error}",
                    technical,
                ) from e
            if lost:
                raise
            raise not_landed(e) from e

    def _overtaken(self, e: GitHubError, branch: str, at: str) -> bool:
        """Whether GitHub refused to move the branch from the commit it was read at because somebody
        else had moved it."""
        return e.status in MOVED and self.github.tip(self.repo, branch) != at

    def _make(self, name: str, value: str, tip: str, ahead: str) -> tuple[str, str]:
        """The commit over the branch's tip and the one for main, which is at ahead, to move to;
        neither on a branch yet."""
        if tip != ahead:
            self._check(tip, ahead)
        text = keepers.renewed(
            f"{self.repo} {self.file} on {self.branch}", self._held(self.branch, tip), name, value
        )
        message = f"rotate {name}"
        if tip == ahead:
            commit = self._commit([tip], text, message)
            return commit, commit
        merged = keepers.merged(
            f"{self.repo} {self.file} on {self.main}", self._held(self.main, ahead), name, value
        )
        commit = self._commit([tip], text, message)
        return commit, self._commit([ahead, commit], merged, f'merge "{message}" into {self.main}')

    def _check(self, tip: str, ahead: str) -> None:
        """StepFailed when main lacks a commit of the branch, which the merge would bring along."""
        count, named = self.github.lacking(self.repo, ahead, tip)
        if count:
            more = "" if count == len(named) else f" and {count - len(named)} more"
            raise StepFailed(
                f"{self.repo}: {self.main} lacks what {self.branch} has: {', '.join(named)}{more}"
            )

    def _held(self, branch: str, tip: str) -> str:
        found = self.github.contents(self.repo, self.file, tip)
        if found is None:
            why = ": no promotion has brought the keeper's wiring there yet"
            raise StepFailed(
                f"{self.repo} has no {self.file} on {branch}{why if branch == self.branch else ''}"
            )
        return found[0]

    def _commit(self, parents: list[str], text: str, message: str) -> str:
        return self.github.commit_over(
            self.repo, parents, self.file, text, f"{message} {SIGNATURE}"
        )
