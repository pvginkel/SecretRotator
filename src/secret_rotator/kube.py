"""A cluster's Kubernetes API, as much of it as the rotator uses. By default prd's, under the token
of the secret-rotator ServiceAccount (k8s/cluster-identity.yaml): srviac holds no kubeconfig. dev
is reached through it too (devcluster)."""

import json
import ssl
import time
from collections.abc import Callable

from secret_rotator import exchange

# The prd apiserver's keepalived VIP. Only to a client that asks for this name does the apiserver
# serve its step-ca leaf, which the iac image's trust store verifies; by address it serves a
# certificate of microk8s's own CA.
ADDR = "https://kubernetes-api.home:16443"


class KubeError(exchange.RequestFailed):
    """A request the apiserver did not take, or did not answer."""

    @classmethod
    def unreached(cls, message: str, reason: object) -> "KubeError":
        return cls(message) if isinstance(reason, ssl.SSLError) else Unanswered(message)


class Unanswered(KubeError):
    """No connection to the apiserver: it is off, or nothing listens. A TLS failure is no such
    error: the apiserver answered."""


class Kube:
    """The API client. Its sleep and clock pace the steps that wait on the cluster."""

    def __init__(
        self,
        token: str,
        addr: str = ADDR,
        opener: Callable | None = None,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.addr = addr.rstrip("/")
        # Each request's bearer: a k8s-sa-token plan of the rotator's own token switches it.
        self.token = token
        self.open = opener or exchange.opener()
        self.sleep = sleep
        self.clock = clock

    def bearing(self, token: str) -> "Kube":
        """A client of the same apiserver under another token."""
        return Kube(token, self.addr, self.open, sleep=self.sleep, clock=self.clock)

    def send(
        self, method: str, path: str, data: bytes | None, content_type: str, accept: str
    ) -> exchange.Answer:
        """The answer, whatever its status."""
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": accept,
            "Content-Type": content_type,
        }
        return exchange.send(
            self.open, KubeError, f"{method} {path}", method, self.addr + path, data, headers
        )

    def call(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict | None]:
        """The status and the JSON answer; a 404 is returned, any other status but a 2xx raised."""
        data = None if body is None else json.dumps(body).encode()
        answer = self.send(method, path, data, content_type, "application/json")
        doc = answer.json() if answer.body else None
        if not answer.ok and answer.status != 404:
            raise answer.failed(" ".join(str(answer.said().get("message", "")).split()))
        return answer.status, doc

    def get(self, path: str) -> dict | None:
        """The object; None when there is no such object."""
        status, doc = self.call("GET", path)
        return None if status == 404 else doc

    def items(self, path: str) -> list[dict]:
        """The items of a list; KubeError when the API does not serve the list."""
        status, doc = self.call("GET", path)
        if status == 404:
            raise KubeError(f"GET {path}: HTTP 404: the API does not serve it", status)
        return doc["items"]

    def merge_patch(self, path: str, body: dict) -> dict:
        """A JSON merge patch of the object, which it returns as patched; KubeError when there is
        no such object."""
        status, doc = self.call("PATCH", path, body, content_type="application/merge-patch+json")
        if status == 404:
            raise KubeError(f"PATCH {path}: HTTP 404: no such object", status)
        return doc

    def put_text(self, path: str, text: str, content_type: str) -> None:
        """A PUT of a text body to a service behind the API's service proxy, which answers in its
        own format; KubeError for any status but a 2xx, with the answer's message: the apiserver's
        own refusal is a JSON Status, the service's is its text."""
        answer = self.send("PUT", path, text.encode(), content_type, "*/*")
        if not answer.ok:
            status = answer.said()
            text = status.get("message", "") if status else answer.body.decode(errors="replace")
            raise answer.failed(" ".join(str(text).split()))
