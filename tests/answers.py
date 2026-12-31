"""Answers the fake systems do not give of themselves, as openers for the clients."""

import email.message
import io
import urllib.error
import urllib.parse

HTML = b"<html>bad gateway</html>"


class FakeResponse(io.BytesIO):
    def __init__(self, status, body):
        super().__init__(body)
        self.status = status


def answering(status, body=b"{}"):
    """Every request is answered with the status, as urllib gives it."""

    def opener(req):
        if 200 <= status < 300:
            return FakeResponse(status, body)
        raise urllib.error.HTTPError(
            req.full_url, status, "err", email.message.Message(), io.BytesIO(body)
        )

    return opener


def failing(error):
    """Every request fails with the error, or, given a function of the request, with what it
    makes."""

    def opener(req):
        raise error if isinstance(error, Exception) else error(req)

    return opener


def garbled(fake, method, path):
    """The fake takes every request, and answers each such one with a 200 that is no JSON."""

    def opener(req):
        answer = fake(req)
        asked = req.get_method(), urllib.parse.urlsplit(req.full_url).path
        return FakeResponse(200, HTML) if asked == (method, path) else answer

    return opener
