"""Elasticsearch's security API, as much of it as the elastic-user kind uses: GET
/_security/_authenticate, the user a basic-auth login is, which any user may call, and POST
/_security/user/<user>/_password, by which a user with manage_security sets a user's password.
Every request logs in by basic auth."""

import base64
import json
from collections.abc import Callable

from secret_rotator import exchange
from secret_rotator.model import StepFailed

REFUSED = 401  # the status of a login Elasticsearch refuses


class ElasticsearchError(exchange.RequestFailed, StepFailed):
    """A request Elasticsearch did not take, or did not answer. A StepFailed, so a step reports it
    by its one sentence, which carries Elasticsearch's own reason and never a password."""


class Elasticsearch:
    """An Elasticsearch, by the base URL it is served at."""

    def __init__(self, base: str, opener: Callable | None = None):
        self.base = base.rstrip("/")
        self.open = opener or exchange.opener()

    def _call(
        self, method: str, path: str, login: str, password: str, body: object = None
    ) -> object:
        """The JSON answer; any status but a 2xx is raised."""
        basic = base64.b64encode(f"{login}:{password}".encode()).decode()
        headers = {"Authorization": f"Basic {basic}", "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        answer = exchange.send(
            self.open,
            ElasticsearchError,
            f"{method} {path}",
            method,
            self.base + path,
            data,
            headers,
        )
        if not answer.ok:
            error = answer.said().get("error")
            raise answer.failed(error.get("reason") if isinstance(error, dict) else error)
        return answer.json()

    def authenticate(self, login: str, password: str) -> dict:
        """The user the login is: its username and roles."""
        return self._call("GET", "/_security/_authenticate", login, password)

    def takes(self, login: str, password: str) -> bool:
        """Whether Elasticsearch takes the login; any other failure than a refusal is raised."""
        try:
            self.authenticate(login, password)
        except ElasticsearchError as e:
            if e.status != REFUSED:
                raise
            return False
        return True

    def set_password(self, login: str, password: str, user: str, new: str) -> None:
        """Sets the user's password, logged in as a user who may: the user itself, or one with
        manage_security."""
        self._call("POST", f"/_security/user/{user}/_password", login, password, {"password": new})
