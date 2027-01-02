"""OpenBao's HTTP API, as much of it as the rotator uses: srviac's iac image has no bao CLI."""

import datetime
import json
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from secret_rotator import exchange
from secret_rotator.contract import MOUNT, is_working_leaf
from secret_rotator.patience import Patience

# The listener port through the leader-tracking VIP (design §8). The 443 front door passes clients
# on as 127.0.0.1, which the rotator AppRole's secret_id_bound_cidrs refuses.
ADDR = "https://secrets.home:8200"
# A client logged in by AppRole logs in again this many seconds before its token's lease ends: the
# rotator's token lives 1 h from login and cannot renew itself (its policy has no token paths).
RELOGIN_MARGIN = 300
# What a node of OpenBao 2.5.4 answers, with a 5xx, to a request it did not take up: one without the
# lead while no node is known to have it, and a sealed one.
NOT_TAKEN_UP = ("local node not active but active cluster node not found", "Vault is sealed")


class OpenBaoError(exchange.RequestFailed):
    """A request OpenBao did not take, or did not answer."""


@dataclass(frozen=True)
class Metadata:
    """A leaf's metadata, as much of it as the rotator reads."""

    custom: dict[str, str]
    max_versions: int  # 0: the mount's


@dataclass(frozen=True)
class Version:
    """One version of a leaf's data."""

    number: int
    data: dict[str, str]
    created: datetime.datetime  # when it was written


class OpenBao:
    def __init__(
        self,
        addr: str = ADDR,
        token: str | None = None,
        opener: Callable | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.addr = addr.rstrip("/")
        self.token = token
        self.open = opener or exchange.opener()
        self.clock = clock
        # The leaf whose role_id and secret_id the client logs in with again when its token's
        # lease ends; None: it never logs in again.
        self.credential_leaf: str | None = None
        # Those of the last login, or of the leaf as this client last wrote it: a token that has
        # ended cannot read the leaf.
        self._credentials: tuple[str, str] | None = None
        self.expires: float | None = None  # when the token's lease ends, by clock
        self._relogging = False
        self.patience = Patience()

    def call(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        query: dict[str, str] | None = None,
        content_type: str = "application/json",
        *,
        repeatable: bool | None = None,
    ) -> tuple[int, dict | None]:
        """The status and the JSON answer; a 404 is returned, any other status but a 2xx raised.

        A request OpenBao did not take up is tried again while it is gone (Patience): one that got
        no connection, and one a node answered so (NOT_TAKEN_UP). One that may have taken effect,
        cut off or answered with another 5xx, is only where it is repeatable: sent twice, it does
        no more than once. By default a GET and a LIST are, and no other request is."""
        self._fresh()
        url = f"{self.addr}/v1/{urllib.parse.quote(path)}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"Content-Type": content_type}
        if self.token is not None:
            headers["X-Vault-Token"] = self.token
        data = None if body is None else json.dumps(body).encode()
        if repeatable is None:
            repeatable = method in ("GET", "LIST")
        while True:
            try:
                answered = self._sent(f"{method} {path}", method, url, data, headers)
            except OpenBaoError as e:
                if e.status is not None and e.refused:
                    self.patience.answered()
                if not _again(e, repeatable) or not self.patience.again(e):
                    raise
            else:
                self.patience.answered()
                return answered

    def _sent(
        self, what: str, method: str, url: str, data: bytes | None, headers: dict[str, str]
    ) -> tuple[int, dict | None]:
        """One try of the call."""
        answer = exchange.send(self.open, OpenBaoError, what, method, url, data, headers)
        doc = answer.json() if answer.body else None
        if not answer.ok and answer.status != 404:
            errors = answer.said().get("errors", [])
            raise answer.failed("; ".join(" ".join(e.split()) for e in errors))
        return answer.status, doc

    def _fresh(self) -> None:
        """Logs in again when the token's lease is about to end, or has ended while nothing was
        asked: with the leaf's credentials while the token can still read them, else with those in
        hand. The requests that read them do not log in again themselves."""
        if (
            self.credential_leaf is None
            or self.expires is None
            or self._relogging
            or self.clock() < self.expires - RELOGIN_MARGIN
        ):
            return
        self._relogging = True
        try:
            ended = self.clock() >= self.expires
            self.login_approle(*(self._credentials if ended else self._stored_credentials()))
        finally:
            self._relogging = False

    def _stored_credentials(self) -> tuple[str, str]:
        leaf = self.credential_leaf
        return self.value(leaf, "role_id"), self.value(leaf, "secret_id")

    def _wrote(self, leaf: str) -> None:
        """A rotation of the client's own AppRole writes the new secret_id to the credential leaf
        before it destroys the old one."""
        if leaf == self.credential_leaf:
            self._credentials = self._stored_credentials()

    def login_approle(self, role_id: str, secret_id: str) -> None:
        """A login whose answer was lost leaves a token nobody holds, which ends with its lease."""
        _, doc = self.call(
            "POST",
            "auth/approle/login",
            {"role_id": role_id, "secret_id": secret_id},
            repeatable=True,
        )
        self.token = doc["auth"]["client_token"]
        self._credentials = role_id, secret_id
        lease = doc["auth"].get("lease_duration") or 0
        self.expires = self.clock() + lease if lease else None

    def leaves(self, prefix: str = "") -> list[str]:
        """Every leaf under the prefix. The rotator's working leaves are left out unless the
        prefix is among them: leaves("rotator/staging/") lists the staging leaves."""
        status, doc = self.call("LIST", f"{MOUNT}/metadata/{prefix}")
        found = []
        for name in [] if status == 404 else doc["data"]["keys"]:
            if is_working_leaf(prefix + name) and not is_working_leaf(prefix):
                continue
            if name.endswith("/"):
                found += self.leaves(prefix + name)
            else:
                found.append(prefix + name)
        return sorted(found)

    def metadata(self, leaf: str) -> dict[str, str] | None:
        """The leaf's custom_metadata; None when the store has no such leaf."""
        found = self.leaf_metadata(leaf)
        return None if found is None else found.custom

    def leaf_metadata(self, leaf: str) -> Metadata | None:
        """None when the store has no such leaf."""
        status, doc = self.call("GET", f"{MOUNT}/metadata/{leaf}")
        if status == 404:
            return None
        return Metadata(doc["data"].get("custom_metadata") or {}, doc["data"]["max_versions"])

    def subkeys(self, leaf: str) -> set[str] | None:
        """The data key names of the current version, without their values; None when that
        version is deleted or destroyed, or the leaf does not exist."""
        status, doc = self.call("GET", f"{MOUNT}/subkeys/{leaf}", query={"depth": "1"})
        subkeys = None if status == 404 else doc["data"]["subkeys"]
        return None if subkeys is None else set(subkeys)

    def patch_metadata(
        self, leaf: str, custom: dict[str, str | None], max_versions: int | None = None
    ) -> None:
        """A merge patch of custom_metadata: keys it does not name are kept (never a put), a None
        value removes its key; with max_versions, that too. Refused when the store has no such
        leaf."""
        path = f"{MOUNT}/metadata/{leaf}"
        body: dict = {"custom_metadata": custom} if custom else {}
        if max_versions is not None:
            body["max_versions"] = max_versions
        status, _ = self.call("PATCH", path, body, content_type="application/merge-patch+json")
        if status == 404:
            raise OpenBaoError(f"PATCH {path}: HTTP 404: no leaf {leaf}", status)

    def read(self, leaf: str, version: int | None = None) -> Version | None:
        """A version of the leaf's data, the current one by default; None when the leaf does not
        exist or that version is deleted or destroyed."""
        query = None if version is None else {"version": str(version)}
        status, doc = self.call("GET", f"{MOUNT}/data/{leaf}", query=query)
        if status == 404:
            return None
        meta = doc["data"]["metadata"]
        created = datetime.datetime.fromisoformat(meta["created_time"])
        return Version(meta["version"], doc["data"]["data"], created)

    def write(self, leaf: str, data: dict[str, str], cas: int | None = None) -> int:
        """Writes the leaf's whole data as a new version, whose number it returns. With cas, only
        while the current version is cas (0: the leaf does not exist yet)."""
        body: dict = {"data": data}
        if cas is not None:
            body["options"] = {"cas": cas}
        _, doc = self.call("POST", f"{MOUNT}/data/{leaf}", body)
        self._wrote(leaf)
        return doc["data"]["version"]

    def create(self, leaf: str, data: dict[str, str]) -> None:
        """Writes the first version of a leaf; refused when the leaf already exists."""
        self.write(leaf, data, cas=0)

    def patch(self, leaf: str, data: dict[str, str | None], cas: int) -> int:
        """A KV v2 merge patch of the leaf's data, only while its current version is cas: keys it
        does not name are kept, a None value removes its key. Returns the new version's number."""
        path = f"{MOUNT}/data/{leaf}"
        status, doc = self.call(
            "PATCH",
            path,
            {"data": data, "options": {"cas": cas}},
            content_type="application/merge-patch+json",
        )
        if status == 404:
            raise OpenBaoError(f"PATCH {path}: HTTP 404: no leaf {leaf}", status)
        self._wrote(leaf)
        return doc["data"]["version"]

    def value(self, leaf: str, key: str) -> str:
        """One key of the leaf's current version; refused as a 404 when there is none."""
        version = self.read(leaf)
        if version is None or not version.data.get(key):
            raise OpenBaoError(
                f"{leaf}#{key} cannot be read: no such leaf, or no such key in its current version",
                404,
            )
        return version.data[key]

    def destroy(self, leaf: str) -> None:
        """Deletes the leaf with every version and its metadata."""
        self.call("DELETE", f"{MOUNT}/metadata/{leaf}")


def _again(e: OpenBaoError, repeatable: bool) -> bool:
    """Whether the request that failed so may be sent again."""
    if e.status is None:
        return e.unconnected or (repeatable and e.cut_off)
    return e.status >= 300 and not e.refused and (repeatable or str(e).endswith(NOT_TAKEN_UP))
