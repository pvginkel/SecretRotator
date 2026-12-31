"""KubeCoder's controller API, as much of it as the kubecoder-client kind uses (KubeCoder
docs/api/controller-api.md, Clients): GET /clients, the named clients and whether each is static or
minted, and POST /clients, which mints a client's credential and ends the one the client held. Any
named client may call either, with its credential as bearer."""

import json
from collections.abc import Callable

from secret_rotator import exchange
from secret_rotator.model import StepFailed

REFUSED = 401  # the status of a bearer the controller does not take


class KubeCoderError(exchange.RequestFailed, StepFailed):
    """A request the controller did not take, or did not answer. A StepFailed, so a step reports it
    by its one sentence, which carries the title of the controller's problem+json answer, which
    alone tells its two 409s on the client routes apart, and never a credential."""


class KubeCoder:
    """KubeCoder's controller, by the base URL it is served at."""

    def __init__(self, base: str, opener: Callable | None = None):
        self.base = base.rstrip("/")
        self.open = opener or exchange.opener()

    def _call(self, method: str, path: str, bearer: str, body: object = None) -> object:
        """The JSON answer; any status but a 2xx is raised."""
        headers = {"Authorization": f"Bearer {bearer}", "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        answer = exchange.send(
            self.open, KubeCoderError, f"{method} {path}", method, self.base + path, data, headers
        )
        if not answer.ok:
            raise answer.failed(answer.said().get("title"))
        return answer.json()

    def clients(self, bearer: str) -> dict[str, str]:
        """Each named client's source, static or minted, by its name."""
        doc = self._call("GET", "/clients", bearer)
        return {item["name"]: item["source"] for item in doc["items"]}

    def takes(self, bearer: str) -> bool:
        """Whether the controller takes the credential; any other failure than a refusal is
        raised."""
        try:
            self.clients(bearer)
        except KubeCoderError as e:
            if e.status != REFUSED:
                raise
            return False
        return True

    def mint(self, bearer: str, client: str) -> str:
        """A new credential for the client, which ends the one the client held."""
        return self._call("POST", "/clients", bearer, {"name": client})["credential"]
