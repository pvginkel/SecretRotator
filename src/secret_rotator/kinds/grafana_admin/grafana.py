"""Grafana's HTTP API, as much of it as the grafana-admin kind uses: GET /api/user, the user a
basic-auth login is, and PUT /api/admin/users/:id/password, by which a Grafana server admin sets a
user's password. Every request logs in by basic auth."""

import base64
import json
from collections.abc import Callable

from secret_rotator import exchange
from secret_rotator.model import StepFailed

REFUSED = 401  # the status of a login Grafana refuses


class GrafanaError(exchange.RequestFailed, StepFailed):
    """A request Grafana did not take, or did not answer. A StepFailed, so a step reports it by its
    one sentence, which carries Grafana's own message and never a password."""


class Grafana:
    """A Grafana, by the base URL it is served at."""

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
            self.open, GrafanaError, f"{method} {path}", method, self.base + path, data, headers
        )
        if not answer.ok:
            raise answer.failed(answer.said().get("message"))
        return answer.json()

    def user(self, login: str, password: str) -> dict:
        """The user the login is: its id, login and isGrafanaAdmin."""
        return self._call("GET", "/api/user", login, password)

    def set_password(self, login: str, password: str, user_id: int, new: str) -> None:
        """Sets the password of the user by its id, logged in as a Grafana server admin."""
        self._call(
            "PUT", f"/api/admin/users/{user_id}/password", login, password, {"password": new}
        )
