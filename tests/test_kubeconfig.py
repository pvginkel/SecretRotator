"""The access a kubeconfig gives to a cluster it names (kubeconfig): the apiserver, its CA and the
cluster's token; and what a value that gives none is refused for. The tokens of all its clusters are
the k8s-sa-token kind's (test_k8s_sa_token)."""

import base64
import re

import pytest
from test_k8s_sa_token import DEV_ADDR, kubeconfig, pem

from secret_rotator.kubeconfig import access
from secret_rotator.model import StepFailed


def test_a_kubeconfig_names_a_cluster_s_apiserver_its_ca_and_its_token():
    value = kubeconfig({"dev": "d.e.v", "prd": "p.r.d"}, account="ro")
    assert access(value, "dev", "it") == (DEV_ADDR, pem("dev"), "d.e.v")


@pytest.mark.parametrize(
    ("value", "error"),
    [
        ("a.b.c", "it holds a bare token, not a kubeconfig naming dev's apiserver"),
        (kubeconfig({"prd": "x.y.z"}), "it holds a kubeconfig without cluster dev"),
        (
            kubeconfig({"dev": "x.y.z"}).replace(DEV_ADDR, "http://10.1.3.3:16443"),
            "it's cluster dev names no https server",
        ),
        (
            kubeconfig({"dev": "x.y.z"}).replace(
                base64.b64encode(pem("dev").encode()).decode(), "bm90IGEgY2VydGlmaWNhdGU="
            ),
            "it's cluster dev has no certificate-authority-data",
        ),
    ],
    ids=["bare", "no-dev", "http", "no-ca"],
)
def test_a_kubeconfig_that_does_not_name_dev_s_apiserver_and_ca_is_refused(value, error):
    with pytest.raises(StepFailed, match=f"^{re.escape(error)}$"):
        access(value, "dev", "it")
