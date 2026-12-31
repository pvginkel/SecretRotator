"""The one HTTP exchange (design §4.5), seen from each client that sends its requests through it:
which failure changed nothing, a refusal (4xx) or a request that never left, and which may have
taken effect, any other; that no failure, neither its sentence nor its technical detail, holds the
token the request carried, a token that cannot be sent among them; the answers of a real connection;
and that no other module of the package reaches for urllib's or http.client's requests."""

import ast
import base64
import dataclasses
import http.client
import http.server
import ssl
import threading
import urllib.error
from collections.abc import Callable
from pathlib import Path

import pytest
from answers import HTML, FakeResponse, answering, failing

from secret_rotator import exchange
from secret_rotator.exchange import RequestFailed, refused
from secret_rotator.github import GitHub, GitHubError
from secret_rotator.jenkins import Jenkins, JenkinsError
from secret_rotator.kinds.elastic_user.elasticsearch import Elasticsearch, ElasticsearchError
from secret_rotator.kinds.google_sa_key.google import Account, Google, GoogleError
from secret_rotator.kinds.grafana_admin.grafana import Grafana, GrafanaError
from secret_rotator.kinds.keycloak_client.keycloak import Keycloak, KeycloakError
from secret_rotator.kinds.kubecoder_client.kubecoder import KubeCoder, KubeCoderError
from secret_rotator.kinds.rgw_admin.rgw import Admin, Key, RgwError, utcnow
from secret_rotator.kinds.rgw_admin.rgw import Unanswered as RgwUnanswered
from secret_rotator.kinds.step_ca_password.stepca import StepCa, StepCaError
from secret_rotator.kube import Kube, KubeError, Unanswered
from secret_rotator.model import StepFailed, failure, not_landed
from secret_rotator.openbao import OpenBao, OpenBaoError
from secret_rotator.telegram import Telegram, TelegramError
from secret_rotator.youtrack import YouTrack, YouTrackError

BASE = "https://system.home"
RGW = "http://192.168.188.24:7480"
SECRET = "SECRET-of-the-client"  # what every token below starts with


def jenkins(opener, token):
    client = Jenkins(BASE, opener)
    client.authenticate("admin", token)
    return client.json("/whoAmI/api/json")


def github(opener, token):
    client = GitHub(BASE, opener)
    client.authenticate(token)
    return client.hook_config("a/b", 1)


def keycloak(opener, token):
    client = Keycloak(BASE, "homelab", opener)
    client.token = token
    return client.regenerate("uuid")


@dataclasses.dataclass(frozen=True)
class Client:
    """A client: its error, the words that name the request ask sends through the opener with the
    token, and what carries the token as it is: a header, or the URL; None where it is encoded."""

    error: type[RequestFailed]
    what: str
    carrier: str | None
    ask: Callable


CLIENTS = {
    "openbao": Client(
        OpenBaoError,
        "GET kv/metadata/shared/wifi",
        "X-Vault-Token",
        lambda opener, token: OpenBao(BASE, token, opener).metadata("shared/wifi"),
    ),
    "kube": Client(
        KubeError,
        "GET /api/v1/namespaces",
        "Authorization",
        lambda opener, token: Kube(token, BASE, opener).get("/api/v1/namespaces"),
    ),
    "jenkins": Client(JenkinsError, "GET /whoAmI/api/json", None, jenkins),
    "github": Client(GitHubError, "GET /repos/a/b/hooks/1/config", "Authorization", github),
    "youtrack": Client(
        YouTrackError,
        "GET /api/issues",
        "Authorization",
        lambda opener, token: YouTrack(token, BASE, opener).open_card("a-tag"),
    ),
    "telegram": Client(
        TelegramError,
        "sendMessage",
        "URL",
        lambda opener, token: Telegram(token, 1, opener).send("hi"),
    ),
    "grafana": Client(
        GrafanaError,
        "GET /api/user",
        None,
        lambda opener, token: Grafana(BASE, opener).user("admin", token),
    ),
    "elasticsearch": Client(
        ElasticsearchError,
        "GET /_security/_authenticate",
        None,
        lambda opener, token: Elasticsearch(BASE, opener).authenticate("elastic", token),
    ),
    "google": Client(
        GoogleError,
        "GET /v1/projects/-/serviceAccounts/a@b/keys",
        "Authorization",
        lambda opener, token: Account(Google(opener), "a@b", token).key_ids(),
    ),
    "kubecoder": Client(
        KubeCoderError,
        "GET /clients",
        "Authorization",
        lambda opener, token: KubeCoder(BASE, opener).clients(token),
    ),
    "keycloak": Client(
        KeycloakError,
        "POST /admin/realms/homelab/clients/uuid/client-secret",
        "Authorization",
        keycloak,
    ),
    "rgw": Client(
        RgwError,
        f"GET {RGW}/admin/user",
        "Authorization",
        lambda opener, token: Admin(RGW, Key(token, SECRET), opener, utcnow).keys("k8s"),
    ),
    # Its requests carry no token.
    "step-ca": Client(
        StepCaError,
        f"GET {BASE}/provisioners",
        None,
        lambda opener, token: StepCa(BASE, opener).provisioners(),
    ),
}
SENDS_AS_IT_IS = [name for name, client in CLIENTS.items() if client.carrier]
ENCODES = ["jenkins", "grafana", "elasticsearch"]


def failed(name, opener, token=SECRET):
    """The failure of the client's request, neither of whose texts holds the token."""
    client = CLIENTS[name]
    with pytest.raises(client.error) as caught:
        client.ask(opener, token)
    error, technical = failure(caught.value)
    encoded = [base64.b64encode(f"{u}:{token}".encode()).decode() for u in ("admin", "elastic")]
    for text in (error, technical, repr(caught.value)):
        assert not any(held in text for held in (SECRET, token, *encoded)), text
    assert error.startswith(f"{client.what}: "), error
    return caught.value


@pytest.mark.parametrize("name", CLIENTS)
class TestEveryClient:
    @pytest.mark.parametrize("status", [400, 401, 403, 429])
    def test_a_4xx_answer_changed_nothing(self, name, status):
        e = failed(name, answering(status))
        assert (str(e), e.status) == (f"{CLIENTS[name].what}: HTTP {status}", status)
        assert e.refused and refused(e)

    @pytest.mark.parametrize("status", [307, 500, 502, 503])
    def test_any_other_answer_but_a_2xx_may_have_taken_effect(self, name, status):
        e = failed(name, answering(status))
        assert (str(e), e.status) == (f"{CLIENTS[name].what}: HTTP {status}", status)
        assert not e.refused and not refused(e)

    @pytest.mark.parametrize(
        "error",
        [
            urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")),
            urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed")),
            ConnectionResetError(104, "Connection reset by peer"),
            TimeoutError("timed out"),
            http.client.IncompleteRead(b"{"),
        ],
        ids=lambda e: type(getattr(e, "reason", e)).__name__,
    )
    def test_a_request_without_an_answer_may_have_taken_effect(self, name, error):
        e = failed(name, failing(error))
        assert str(e).startswith(f"{CLIENTS[name].what}: transport error: ")
        assert e.status is None and not e.refused


# telegram does not read what a message it sent is answered with.
@pytest.mark.parametrize("name", [name for name in CLIENTS if name != "telegram"])
def test_a_2xx_that_is_no_json_may_have_taken_effect(name):
    e = failed(name, answering(200, HTML))
    assert str(e) == f"{CLIENTS[name].what}: HTTP 200, not a JSON answer"
    assert e.status == 200 and not e.refused


class TestATokenThatCannotBeSent:
    @pytest.mark.parametrize("token", [f"{SECRET}\n", f"{SECRET}€"], ids=["newline", "euro"])
    @pytest.mark.parametrize("name", SENDS_AS_IT_IS)
    def test_the_request_never_leaves_and_its_failure_holds_nothing_of_the_token(self, name, token):
        sent = []
        e = failed(name, lambda req: sent.append(req) or FakeResponse(200, b"{}"), token)
        what, carrier = CLIENTS[name].what, CLIENTS[name].carrier
        why = (
            "a URL no request can carry"
            if carrier == "URL"
            else f"the {carrier} header holds a character no header can carry"
        )
        assert str(e) == f"{what}: not sent: {why}"
        assert "€" not in "".join(failure(e))
        assert sent == [] and e.status is None and e.refused
        assert not_landed(e).landed is False

    @pytest.mark.parametrize("token", [f"{SECRET}\n", f"{SECRET}€"], ids=["newline", "euro"])
    @pytest.mark.parametrize("name", ENCODES)
    def test_basic_auth_carries_it_and_its_refusal_holds_nothing_of_it(self, name, token):
        assert str(failed(name, answering(401), token)) == f"{CLIENTS[name].what}: HTTP 401"


class TestWhatAClientTellsApart:
    @pytest.mark.parametrize(
        ("name", "reason", "error"),
        [
            ("kube", OSError(113, "No route to host"), Unanswered),
            ("kube", ssl.SSLError("bad certificate"), KubeError),
            ("rgw", OSError(113, "No route to host"), RgwUnanswered),
            ("rgw", ssl.SSLError("bad certificate"), RgwUnanswered),
        ],
    )
    def test_no_connection_is_unanswered_and_to_a_cluster_a_tls_failure_is_not(
        self, name, reason, error
    ):
        assert type(failed(name, failing(urllib.error.URLError(reason)))) is error

    def test_a_message_to_telegram_that_breaks_off_is_named_by_the_error_s_type_alone(self):
        e = failed("telegram", failing(lambda req: OSError(f"lost {req.full_url}")))
        assert str(e) == "sendMessage: transport error: OSError"


class TestTheAnswer:
    def ask(self, opener):
        return exchange.send(opener, RequestFailed, "PUT /x", "PUT", f"{BASE}/x")

    def test_an_error_answer_whose_body_breaks_off_is_still_its_status(self):
        class Broken(FakeResponse):
            def read(self, *args):
                raise http.client.IncompleteRead(b"")

        def opener(req):
            raise urllib.error.HTTPError(req.full_url, 403, "err", {}, Broken(403, b""))

        answer = self.ask(opener)
        assert (answer.status, answer.body, answer.ok) == (403, b"", False)
        assert answer.failed().refused

    @pytest.mark.parametrize(
        ("body", "said"),
        [(b'{"error": "no"}', {"error": "no"}), (b"[1]", {}), (HTML, {}), (b"", {}), (b"\xff", {})],
    )
    def test_what_an_error_says_is_the_json_object_its_body_is(self, body, said):
        assert self.ask(answering(400, body)).said() == said

    @pytest.mark.parametrize(
        ("why", "error"),
        [("no", "PUT /x: HTTP 400: no"), ("", "PUT /x: HTTP 400"), ({"a": 1}, "PUT /x: HTTP 400")],
    )
    def test_a_failure_gives_the_reason_that_is_words(self, why, error):
        assert str(self.ask(answering(400)).failed(why)) == error

    def test_it_shows_no_body(self):
        assert SECRET not in repr(self.ask(answering(200, SECRET.encode())))


class Handler(http.server.BaseHTTPRequestHandler):
    """A 200 at /ok, a 403 at /no, a 307 at /moved, an answer cut short at /cut, and no
    answer at any other path."""

    def do_PUT(self):
        # A connection closed over a body nobody read is reset, its answer lost.
        self.rfile.read(int(self.headers["Content-Length"]))
        status = {"/ok": 200, "/no": 403, "/moved": 307, "/cut": 200}.get(self.path)
        if status is None:
            return
        self.send_response(status)
        self.send_header("Content-Length", "9" if self.path == "/cut" else "2")
        self.send_header("X-Path", self.path)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture
def served():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


class TestOverAConnection:
    def ask(self, served, path):
        url, headers = f"{served}{path}", {"Authorization": f"Bearer {SECRET}"}
        return exchange.send(
            exchange.opener(), RequestFailed, f"PUT {path}", "PUT", url, b"{}", headers
        )

    @pytest.mark.parametrize(("path", "status"), [("/ok", 200), ("/no", 403), ("/moved", 307)])
    def test_an_answer_has_its_status_its_headers_and_its_body(self, served, path, status):
        answer = self.ask(served, path)
        assert (answer.status, answer.headers["X-Path"], answer.body) == (status, path, b"{}")

    @pytest.mark.parametrize(
        ("path", "error"),
        [
            ("/cut", "PUT /cut: transport error: IncompleteRead(2 bytes read, 7 more expected)"),
            ("/gone", "PUT /gone: transport error: RemoteDisconnected('Remote end closed "),
        ],
    )
    def test_an_answer_cut_short_or_never_given_is_none(self, served, path, error):
        with pytest.raises(RequestFailed) as e:
            self.ask(served, path)
        assert str(e.value).startswith(error) and not e.value.refused

    def test_a_system_that_is_off_takes_no_connection(self):
        with pytest.raises(StepFailed) as e:
            exchange.send(exchange.opener(), RgwError, "GET /x", "GET", "http://127.0.0.1:1/x")
        assert type(e.value) is RgwUnanswered
        assert str(e.value).startswith("GET /x: transport error: [Errno 111]")


def test_no_other_module_reaches_for_an_http_request():
    package = Path(exchange.__file__).parent
    found = set()
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom):
                names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
            if {"http.client", "urllib.request", "urllib.error"} & set(names):
                found.add(str(path.relative_to(package)))
    assert found == {"exchange.py"}
