"""What a k8s-sa-token key holds: one ServiceAccount token per cluster its args name, bare (one
cluster) or as a kubeconfig whose clusters, by name, are those, each with the token of its one
context's user; and the Secret a token names. A token Secret's token
(`kubernetes.io/service-account-token`) carries the legacy claims, which name its Secret; a bounded
token, from the TokenRequest API, names none and expires on its own."""

import base64
import json
import secrets

from secret_rotator import kubeconfig
from secret_rotator.model import StepFailed

NAMESPACE = "kubernetes.io/serviceaccount/namespace"
SERVICE_ACCOUNT = "kubernetes.io/serviceaccount/service-account.name"
SECRET = "kubernetes.io/serviceaccount/secret.name"
# The characters and length of the suffix generateName gives a name (Kubernetes' utilrand.String).
SUFFIX = "bcdfghjklmnpqrstvwxz2456789"
SUFFIX_LENGTH = 5


def tokens_of(value: str, clusters: tuple[str, ...], what: str) -> dict[str, str]:
    """The token the value holds for each of the clusters: the value itself for one cluster, or
    the token of each cluster of a kubeconfig, whose clusters must be those. what: the key, in
    words."""
    doc = kubeconfig.parse(value, what)
    if doc is None:
        if len(clusters) != 1:
            raise StepFailed(
                f"{what} holds one bare token, not one per cluster of {', '.join(clusters)}"
            )
        return {clusters[0]: value.strip()}
    held = sorted(kubeconfig.named(doc, "clusters", what))
    if held != sorted(clusters):
        raise StepFailed(
            f"{what} holds a kubeconfig of cluster(s) {', '.join(held) or 'none'}, not "
            f"{', '.join(sorted(clusters))}"
        )
    return {cluster: kubeconfig.token_on(doc, cluster, what) for cluster in clusters}


def replaced(value: str, clusters: tuple[str, ...], cluster: str, new: str, what: str) -> str:
    """The value with the cluster's token replaced by new and nothing else changed: a kubeconfig
    keeps its servers, CAs, contexts and other tokens."""
    tokens = tokens_of(value, clusters, what)
    old = tokens[cluster]
    if old not in value:
        raise StepFailed(
            f"{what} does not hold its token on {cluster} verbatim, so it cannot be replaced"
        )
    result = value.replace(old, new)
    if tokens_of(result, clusters, what) != tokens | {cluster: new}:
        raise StepFailed(f"{what} with its token on {cluster} replaced does not hold the new one")
    return result


def claims(token: str, what: str) -> tuple[str, str, str]:
    """The namespace, ServiceAccount and Secret a token Secret's token names, unverified. what: the
    token, in words."""
    payload = token.split(".")[1]
    try:
        doc = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        doc = None
    named = (
        [doc.get(c) for c in (NAMESPACE, SERVICE_ACCOUNT, SECRET)] if isinstance(doc, dict) else []
    )
    if not (named and all(isinstance(n, str) and n for n in named)):
        raise StepFailed(
            f"{what} names no token Secret: it is not a ServiceAccount token Secret's token"
        )
    namespace, account, secret = named
    return namespace, account, secret


def successor(account: str) -> str:
    """A name for a new token Secret of the ServiceAccount: `<account>-token-` and the suffix
    generateName would give it, as k8s/cluster-identity.yaml names the rotator's."""
    suffix = "".join(secrets.choice(SUFFIX) for _ in range(SUFFIX_LENGTH))
    return f"{account}-token-{suffix}"
