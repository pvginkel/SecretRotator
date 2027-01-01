"""DockerImages backup-server over HTTP (its api.md), as an opener for secret_rotator.backup.Backup:
the read of a scope's credential with the management token, and an upload with the scope's own."""

import io
import json
import re
import urllib.error
import urllib.parse

from secret_rotator.backup import ADDR

TOKEN = "SECRET-upload-token"


class FakeResponse(io.BytesIO):
    def __init__(self, status, body):
        super().__init__(body)
        self.status = status


class FakeBackupServer:
    def __init__(self, management):
        self.management = management  # the management token it takes, or what reads it
        self.scopes = {"srviac-secrets": TOKEN}
        self.uploads = []  # (object, valid_for, body)
        self.requests = []  # (method, path and query)
        self.broken = {}  # method -> the status it answers, or the exception it raises

    def __call__(self, req):
        url = urllib.parse.urlsplit(req.full_url)
        assert f"{url.scheme}://{url.netloc}" == ADDR, url
        method = req.get_method()
        self.requests.append((method, url.path + (f"?{url.query}" if url.query else "")))
        if isinstance(how := self.broken.get(method), Exception):
            raise how
        if how is not None:
            return self.answer(how, b"upload failed\n")
        bearer = (req.get_header("Authorization") or "").removeprefix("Bearer ")
        if method == "GET":
            return self.credential(url.path, bearer)
        assert (method, url.path) == ("POST", "/upload"), (method, url.path)
        scope = next((s for s, token in self.scopes.items() if token == bearer), None)
        if scope is None:
            return self.answer(401, b"invalid token\n")
        query = dict(urllib.parse.parse_qsl(url.query))
        name = f"{scope}/20261005T04313{len(self.uploads)}Z_{query['filename']}.age"
        self.uploads.append((name, query["valid_for"], req.data))
        return self.json(201, {"object": name, "size": len(req.data)})

    def credential(self, path, bearer):
        taken = self.management() if callable(self.management) else self.management
        if bearer != taken:
            return self.json(401, {"error": "unauthorized", "message": "Invalid token."})
        scope = re.fullmatch(r"/credentials/([a-z0-9-]+)", path)[1]
        if scope not in self.scopes:
            message = f"No credential for scope {scope}."
            return self.json(404, {"error": "not_found", "message": message})
        record = {"scope": scope, "token": self.scopes[scope], "retention": 100, "kind": "upload"}
        return self.json(200, record)

    def json(self, status, doc):
        return self.answer(status, json.dumps(doc).encode())

    @staticmethod
    def answer(status, body):
        if status >= 400:
            raise urllib.error.HTTPError(ADDR, status, "err", {}, io.BytesIO(body))
        return FakeResponse(status, body)
