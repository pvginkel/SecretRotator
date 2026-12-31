"""A kubeconfig as a key of the store holds it: its clusters, users and contexts, each by its name,
the token of a cluster's one context's user, and the apiserver and CA it names for a cluster. No
error carries a token."""

import base64
import binascii
import re

import yaml

from secret_rotator.model import StepFailed

# A JWT: three base64url segments.
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def parse(value: str, what: str) -> dict | None:
    """The kubeconfig the value holds; None for a bare token. what: the key, in words."""
    if JWT.fullmatch(value.strip()):
        return None
    try:
        doc = yaml.safe_load(value)
    except yaml.YAMLError:
        doc = None
    if not (isinstance(doc, dict) and doc.get("kind") == "Config"):
        raise StepFailed(f"{what} holds neither a token nor a kubeconfig")
    return doc


def named(doc: dict, section: str, what: str) -> dict[str, dict]:
    """The entries of a kubeconfig's clusters, users or contexts, each by its name."""
    field = section.removesuffix("s")
    entries = [e if isinstance(e, dict) else {} for e in doc.get(section) or []]
    names = [e.get("name") for e in entries]
    if not all(isinstance(n, str) for n in names) or len(set(names)) != len(names):
        raise StepFailed(f"{what} holds a kubeconfig whose {section} are not each named once")
    return {e["name"]: e.get(field) if isinstance(e.get(field), dict) else {} for e in entries}


def token_on(doc: dict, cluster: str, what: str) -> str:
    """The token of the user of the kubeconfig's one context on the cluster."""
    users = [
        c.get("user") for c in named(doc, "contexts", what).values() if c.get("cluster") == cluster
    ]
    if len(users) != 1:
        raise StepFailed(
            f"{what} holds a kubeconfig of {len(users)} contexts on cluster {cluster}, not one"
        )
    token = (named(doc, "users", what).get(users[0]) or {}).get("token")
    if not (isinstance(token, str) and JWT.fullmatch(token)):
        raise StepFailed(f"the user of {what}'s context on cluster {cluster} has no token")
    return token


def access(value: str, cluster: str, what: str) -> tuple[str, str, str]:
    """The apiserver a kubeconfig names for the cluster, its CA as PEM, and the cluster's token."""
    doc = parse(value, what)
    if doc is None:
        raise StepFailed(
            f"{what} holds a bare token, not a kubeconfig naming {cluster}'s apiserver"
        )
    entry = named(doc, "clusters", what).get(cluster)
    if entry is None:
        raise StepFailed(f"{what} holds a kubeconfig without cluster {cluster}")
    server = entry.get("server")
    if not (isinstance(server, str) and server.startswith("https://")):
        raise StepFailed(f"{what}'s cluster {cluster} names no https server")
    try:
        ca = base64.b64decode(entry.get("certificate-authority-data") or "", validate=True)
        pem = ca.decode("ascii")
    except (binascii.Error, TypeError, UnicodeDecodeError):
        pem = ""
    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise StepFailed(f"{what}'s cluster {cluster} has no certificate-authority-data")
    return server, pem, token_on(doc, cluster, what)
