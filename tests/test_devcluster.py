"""The dev cluster as a step reaches it (devcluster; design R112): at the apiserver and CA the
KubeCoder catalog's dev write kubeconfig names, with its token, by a client that trusts that CA
alone; and whether dev answers, which it does also when it refuses."""

import datetime
import ssl
import urllib.error

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from plans import client
from test_k8s_sa_token import (
    DEV_ADDR,
    DEV_WHAT,
    DEV_WRITE_KEY,
    NS,
    RW_SECRET,
    World,
    kubeconfig,
    pem,
)

from secret_rotator.devcluster import Dev, connect
from secret_rotator.model import StepFailed


def test_dev_is_reached_at_the_server_and_ca_of_the_catalog_s_dev_write_kubeconfig():
    world = World()
    kube = Dev(world.connect).kube(client(world.bao))
    assert (kube.addr, kube.token) == (DEV_ADDR, world.dev_rw)
    assert world.cas == {pem("dev")}
    broken = World({DEV_WRITE_KEY: kubeconfig({"prd": world.rw})})
    with pytest.raises(StepFailed, match=f"^{DEV_WHAT} holds a kubeconfig without cluster dev$"):
        Dev(broken.connect).kube(client(broken.bao))


def test_dev_off_does_not_answer_and_dev_up_answers_even_when_it_refuses():
    world = World()
    dev, bao = Dev(world.connect), client(world.bao)
    assert dev.unanswered(bao) is None
    del world.dev.objects["secrets", NS, RW_SECRET]
    assert dev.unanswered(bao) is None
    world.dev.broken["GET", "/version"] = urllib.error.URLError(
        ssl.SSLCertVerificationError(1, "certificate verify failed")
    )
    assert dev.unanswered(bao) is None
    world.dev.off = True
    assert dev.unanswered(bao) == (
        f"dev does not answer at {DEV_ADDR}: GET /version: transport error: [Errno 113] No "
        f"route to host"
    )


def test_dev_s_client_trusts_the_ca_its_kubeconfig_names_and_no_other():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "microk8s dev")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2036, 1, 1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    ca = certificate.public_bytes(serialization.Encoding.PEM).decode()
    kube = connect("SECRET-dev-write", DEV_ADDR, ca)
    assert (kube.addr, kube.token) == (DEV_ADDR, "SECRET-dev-write")
    trusted = kube.open.keywords["context"].get_ca_certs()
    assert [c["subject"] for c in trusted] == [((("commonName", "microk8s dev"),),)]
