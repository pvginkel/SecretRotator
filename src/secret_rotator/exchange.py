"""The one HTTP exchange every client sends its requests through, and the one rule for what a
request that failed may have done (design §4.5). A client builds its requests and raises its own
kind of RequestFailed. A failure names its request in the client's words, and holds neither the text
of a header nor the URL: either may hold a credential."""

import errno
import functools
import http.client
import json
import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from email.message import Message

TIMEOUT = 30  # seconds
# A connection reset or closed in the handshake, the request or the answer.
CUT_OFF = (ConnectionError, http.client.IncompleteRead, ssl.SSLEOFError)


class RequestFailed(Exception):
    """A request that failed, in one sentence. status: its answer's, None when it got none. sent:
    False when it could not be built, so it never left.

    unconnected: the system took no connection for it, so it never left either. cut_off: its
    connection broke off, and what became of it is not known. Both say that the system is gone for a
    moment, where a request that waited its time out for an answer is neither. They are for a client
    that tries again (OpenBao.call); refused, on which the steps rest, counts neither."""

    unconnected = False
    cut_off = False

    def __init__(self, message: str, status: int | None = None, *, sent: bool = True):
        super().__init__(message)
        self.status = status
        self.sent = sent

    @property
    def refused(self) -> bool:
        """Whether the request changed nothing: it was answered with a 4xx, or it never left. Any
        other may have taken effect: one answered with a 5xx, with a 2xx whose body is not what was
        expected, or not at all."""
        return not self.sent or (self.status is not None and 400 <= self.status < 500)

    @classmethod
    def unreached(cls, message: str, reason: object) -> "RequestFailed":
        """The failure of a request the system took no connection for, for urllib's reason."""
        return cls(message)

    @classmethod
    def lost(cls, what: str, e: Exception) -> "RequestFailed":
        """The failure of a request whose connection broke off, with e, before its answer was
        read."""
        return cls(f"{what}: transport error: {e!r}")


def refused(e: Exception) -> bool:
    """Whether e is the failure of a request that changed nothing."""
    return isinstance(e, RequestFailed) and e.refused


@dataclass(frozen=True)
class Answer:
    """What a request was answered with, whatever the status. what and error: the request's words
    and the client's kind of failure, for a failure this answer is."""

    what: str
    error: type[RequestFailed]
    status: int
    body: bytes = field(repr=False)
    response: http.client.HTTPResponse | urllib.error.HTTPError = field(repr=False)

    @property
    def ok(self) -> bool:
        """A 2xx. A redirect urllib does not follow, as of a PUT, is none."""
        return 200 <= self.status < 300

    @property
    def headers(self) -> Message:
        return self.response.headers

    def json(self) -> object:
        """The body as JSON; the failure raised when it is none."""
        try:
            return json.loads(self.body)
        except ValueError:
            message = f"{self.what}: HTTP {self.status}, not a JSON answer"
            raise self.error(message, self.status) from None

    def said(self) -> dict:
        """The JSON object an error's body is, which gives the system's own reason; {} when it is
        none."""
        try:
            doc = json.loads(self.body)
        except ValueError:
            return {}
        return doc if isinstance(doc, dict) else {}

    def failed(self, why: object = None) -> RequestFailed:
        """The failure an answer that is not ok is. why: the system's own reason, where it gave one
        in words."""
        said = f": {why}" if isinstance(why, str) and why else ""
        return self.error(f"{self.what}: HTTP {self.status}{said}", self.status)


def opener(context: ssl.SSLContext | None = None, timeout: int = TIMEOUT) -> Callable:
    """What opens a request over the network, a TLS certificate verified by the context, by default
    against the system's CAs. timeout: the seconds it waits for an answer."""
    context = context or ssl.create_default_context()
    return functools.partial(urllib.request.urlopen, context=context, timeout=timeout)


def send(
    open: Callable,
    error: type[RequestFailed],
    what: str,
    method: str,
    url: str,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
) -> Answer:
    """Sends a request through the opener: its answer, of whatever status. No answer, and a request
    that cannot be built, are raised as the client's error. what: the request, in the words a
    failure names it by."""
    req = _built(error, what, method, url, data, headers or {})
    try:
        with open(req) as resp:
            return Answer(what, error, resp.status, resp.read(), resp)
    except urllib.error.HTTPError as e:
        return Answer(what, error, e.code, _body(e), e)
    except urllib.error.URLError as e:
        failure = error.unreached(f"{what}: transport error: {e.reason}", e.reason)
        failure.unconnected = _unconnected(e.reason)
        failure.cut_off = not failure.unconnected and isinstance(e.reason, CUT_OFF)
        raise failure from None
    except (OSError, http.client.HTTPException) as e:
        failure = error.lost(what, e)
        failure.cut_off = isinstance(e, CUT_OFF)
        raise failure from None


def _unconnected(reason: object) -> bool:
    """Whether urllib's reason is that of a connection that was never made: refused, no way to the
    host, or no address for its name."""
    return isinstance(reason, ConnectionRefusedError | socket.gaierror) or (
        isinstance(reason, OSError) and reason.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH)
    )


def _built(
    error: type[RequestFailed],
    what: str,
    method: str,
    url: str,
    data: bytes | None,
    headers: Mapping[str, str],
) -> urllib.request.Request:
    """The request, once http.client has taken its URL and each of its headers on a connection that
    is never opened: its own words for one it does not take hold the URL's or the header's text."""
    try:
        req = urllib.request.Request(url, method=method, data=data, headers=dict(headers))
        draft = http.client.HTTPConnection(req.host)
        draft.putrequest(method, req.selector)
    except (ValueError, http.client.InvalidURL):
        raise error(f"{what}: not sent: a URL no request can carry", sent=False) from None
    for name, value in headers.items():
        try:
            draft.putheader(name, value)
        except ValueError:
            why = f"the {name} header holds a character no header can carry"
            raise error(f"{what}: not sent: {why}", sent=False) from None
    return req


def _body(e: urllib.error.HTTPError) -> bytes:
    """An error answer's body; empty when the connection broke off in it, since the status alone
    says what became of the request."""
    try:
        return e.read()
    except (OSError, http.client.HTTPException):
        return b""
