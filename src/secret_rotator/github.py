"""GitHub's REST API, as much of it as the rotator uses: a repository hook's config, its pings and
its deliveries for the github.webhook step, under the token rotator/github holds; a file's contents,
a commit of a new text over it, and how two commits compare for the steps that commit a file
(githubsteps.Commit), under the token their plan names; and a commit made on no branch and a branch
moved forward to it, for a step that puts one commit on two branches. No request or error carries
the token or a hook's secret."""

import base64
import datetime
import json
import re
import time
import urllib.parse
from collections.abc import Callable, Sequence

from secret_rotator import exchange

ADDR = "https://api.github.com"
VERSION = "2022-11-28"  # the X-GitHub-Api-Version the client is written against
PAGE = 100  # deliveries per page, GitHub's maximum
NAMED = 5  # the commits a comparison names at most
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


class GitHubError(exchange.RequestFailed):
    """A request GitHub did not take, or did not answer."""


def delivered_at(delivery: dict) -> datetime.datetime:
    return datetime.datetime.fromisoformat(delivery["delivered_at"])


class GitHub:
    """The API client. Its sleep and clock pace the step that waits on a ping."""

    def __init__(
        self,
        addr: str = ADDR,
        opener: Callable | None = None,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.addr = addr.rstrip("/")
        self.open = opener or exchange.opener()
        self.sleep = sleep
        self.clock = clock
        self.token = ""

    def authenticate(self, token: str) -> None:
        self.token = token

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[object, str]:
        """The JSON answer, None when it has no body, and its Link header; any status but a 2xx
        is raised. path may be a whole URL of the API, as a Link header gives it."""
        url = path if path.startswith(self.addr + "/") else self.addr + path
        shown = urllib.parse.urlsplit(url).path
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": VERSION,
            "User-Agent": "secret-rotator",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        data = None if body is None else json.dumps(body).encode()
        answer = exchange.send(
            self.open, GitHubError, f"{method} {shown}", method, url, data, headers
        )
        if not answer.ok:
            raise answer.failed(answer.said().get("message"))
        return answer.json() if answer.body else None, answer.headers.get("Link") or ""

    def hook_config(self, repo: str, hook: int) -> dict:
        """The hook's config: url, content_type, insecure_ssl, and secret masked when it has one."""
        doc, _ = self.call("GET", f"/repos/{repo}/hooks/{hook}/config")
        return doc

    def set_hook_config(self, repo: str, hook: int, config: dict) -> None:
        self.call("PATCH", f"/repos/{repo}/hooks/{hook}/config", config)

    def ping(self, repo: str, hook: int) -> None:
        """Asks GitHub to send the hook a ping, which it delivers asynchronously."""
        self.call("POST", f"/repos/{repo}/hooks/{hook}/pings")

    def deliveries(
        self, repo: str, hook: int, since: datetime.datetime | None = None
    ) -> list[dict]:
        """The hook's deliveries, newest first: the newest page's, or with since every one
        delivered at or after it. Each: id, guid, delivered_at, redelivery, status, status_code,
        event. GitHub lists them newest first, so the pages stop at the first that reaches back
        before since."""
        found: list[dict] = []
        path = f"/repos/{repo}/hooks/{hook}/deliveries?per_page={PAGE}"
        while True:
            page, link = self.call("GET", path)
            found += page
            more = NEXT.search(link)
            if since is None or not page or more is None or delivered_at(page[-1]) < since:
                break
            path = more[1]
        return found if since is None else [d for d in found if delivered_at(d) >= since]

    def redeliver(self, repo: str, hook: int, delivery: int) -> None:
        self.call("POST", f"/repos/{repo}/hooks/{hook}/deliveries/{delivery}/attempts")

    def contents(self, repo: str, path: str, ref: str) -> tuple[str, str] | None:
        """A file's text and its blob's SHA on a branch or at a commit; None when there is no such
        file."""
        quoted = urllib.parse.quote(path)
        try:
            doc, _ = self.call("GET", f"/repos/{repo}/contents/{quoted}?ref={ref}")
        except GitHubError as e:
            if e.status == 404:
                return None
            raise
        return base64.b64decode(doc["content"]).decode(), doc["sha"]

    def commit_file(
        self, repo: str, path: str, text: str, *, blob: str, branch: str, message: str
    ) -> str:
        """Commits the file's new text to the branch, over the blob it held; the commit's SHA.
        GitHub answers 409 when the file is no longer that blob."""
        body = {
            "message": message,
            "content": base64.b64encode(text.encode()).decode(),
            "sha": blob,
            "branch": branch,
        }
        doc, _ = self.call("PUT", f"/repos/{repo}/contents/{urllib.parse.quote(path)}", body)
        return doc["commit"]["sha"]

    def compare(self, repo: str, base: str, head: str) -> str:
        """How head stands to base: identical, ahead (it has base), behind or diverged."""
        doc, _ = self.call("GET", f"/repos/{repo}/compare/{base}...{head}?per_page=1")
        return doc["status"]

    def lacking(self, repo: str, base: str, head: str) -> tuple[int, list[str]]:
        """What base lacks of head: how many commits, and the oldest NAMED of them, each as
        `<short SHA> <subject>`."""
        doc, _ = self.call("GET", f"/repos/{repo}/compare/{base}...{head}?per_page={NAMED}")
        named = [(c["sha"][:7], c["commit"]["message"].partition("\n")[0]) for c in doc["commits"]]
        return doc["ahead_by"], [f"{sha} {subject}" for sha, subject in named]

    def tip(self, repo: str, branch: str) -> str:
        """The SHA of the commit the branch is at."""
        doc, _ = self.call("GET", f"/repos/{repo}/git/ref/heads/{branch}")
        return doc["object"]["sha"]

    def commit_over(
        self, repo: str, parents: Sequence[str], path: str, text: str, message: str
    ) -> str:
        """Makes a commit with the parents, its files the first one's with the file's new text; its
        SHA. No branch has it until one is moved to it (move)."""
        over, _ = self.call("GET", f"/repos/{repo}/git/commits/{parents[0]}")
        file = {"path": path, "mode": "100644", "type": "blob", "content": text}
        tree = {"base_tree": over["tree"]["sha"], "tree": [file]}
        made, _ = self.call("POST", f"/repos/{repo}/git/trees", tree)
        body = {"message": message, "tree": made["sha"], "parents": list(parents)}
        doc, _ = self.call("POST", f"/repos/{repo}/git/commits", body)
        return doc["sha"]

    def move(self, repo: str, branch: str, sha: str) -> None:
        """Moves the branch forward to the commit, never by force: GitHub answers 422 when the
        branch is at a commit that one does not descend from, as after somebody else's push."""
        body = {"sha": sha, "force": False}
        self.call("PATCH", f"/repos/{repo}/git/refs/heads/{branch}", body)
