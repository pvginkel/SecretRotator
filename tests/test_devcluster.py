"""The dev cluster as a step reaches it (devcluster; design R112): at the apiserver and CA the
KubeCoder catalog's dev write kubeconfig names, with its token, by a client that trusts that CA
alone, which MicroK8s makes without a key usage extension; whether dev answers, which it does also
when it refuses; and the eso.sync there, which waits until dev takes a write of the ExternalSecret
and reports every failure before its own write as one that did not land."""

import datetime
import http.server
import ipaddress
import ssl
import threading
import urllib.error

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fake_cluster import externalsecret
from plans import NOW, client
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

from secret_rotator.cluster import Ref
from secret_rotator.devcluster import Dev, DevSync, connect
from secret_rotator.k8ssteps import EsoSync
from secret_rotator.kube import KubeError, Unanswered
from secret_rotator.model import StepFailed
from secret_rotator.vmsteps import DEV_VM

ES = Ref("app-prd", "app-token")
DRY_RUN = f"{ES.path}?dryRun=All"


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


class Authority:
    """A CA as MicroK8s makes its own, without a key usage extension: the one thing in it that
    Python's strict check refuses."""

    def __init__(self, name):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        public = self.key.public_key()
        certificate = (
            self._certificate(self.name, public)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        self.pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

    def _certificate(self, subject, public):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.name)
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2026, 1, 1))
            .not_valid_after(datetime.datetime(2126, 1, 1))
        )

    def server(self, address, file):
        """The TLS side of an apiserver whose certificate this CA signed for the IP address."""
        key = ec.generate_private_key(ec.SECP256R1())
        named = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))])
        signer = x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key())
        certificate = (
            self._certificate(x509.Name([]), key.public_key())
            .add_extension(named, critical=True)
            .add_extension(signer, critical=False)
            .sign(self.key, hashes.SHA256())
        )
        held = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        file.write_bytes(held + certificate.public_bytes(serialization.Encoding.PEM))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(file)
        return context


def test_dev_s_client_trusts_the_ca_its_kubeconfig_names_and_no_other():
    kube = connect("SECRET-dev-write", DEV_ADDR, Authority("microk8s dev").pem)
    assert (kube.addr, kube.token) == (DEV_ADDR, "SECRET-dev-write")
    trusted = kube.open.keywords["context"].get_ca_certs()
    assert [c["subject"] for c in trusted] == [((("commonName", "microk8s dev"),),)]


class Version(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"gitVersion": "v1.36.2"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.mark.parametrize(
    "address, signed, refused",
    [
        ("127.0.0.1", True, None),
        ("127.0.0.1", False, "unable to get local issuer certificate"),
        ("127.0.0.2", True, "IP address mismatch, certificate is not valid for '127.0.0.1'"),
    ],
    ids=["its own", "another CA's", "another address's"],
)
def test_a_handshake_takes_the_certificate_of_microk8s_s_ca_for_the_address_alone(
    tmp_path, address, signed, refused
):
    """A real one, against a server at 127.0.0.1: no fake of dev makes any."""
    dev = Authority("microk8s dev")
    signer = dev if signed else Authority("another")
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Version) as server:
        tls = signer.server(address, tmp_path / "server.pem")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        kube = connect("SECRET-dev-write", f"https://127.0.0.1:{server.server_port}", dev.pem)
        try:
            if refused is None:
                assert kube.call("GET", "/version") == (200, {"gitVersion": "v1.36.2"})
                return
            with pytest.raises(KubeError, match=f"CERTIFICATE_VERIFY_FAILED.*{refused}") as e:
                kube.call("GET", "/version")
            assert not isinstance(e.value, Unanswered)
        finally:
            server.shutdown()


class Ctx:
    def __init__(self, bao):
        self.bao = client(bao)
        self.now = NOW
        self.progressed = []

    def progress(self, detail):
        self.progressed.append(detail)


class TestDevSync:
    """A sync on dev of one ExternalSecret, which dev holds unless a test takes it away."""

    def world(self, **held):
        world = World(**held)
        world.dev.add("externalsecrets", externalsecret(ES.namespace, ES.name))
        return world

    def sync(self, world, **how):
        return DevSync(Dev(world.connect), ES, **how)

    def patches(self, world):
        return [path for path, _ in world.dev.patches()]

    def unlanded(self, world, **how):
        """The error of a sync that fails, which reports that it did not land and wrote nothing."""
        with pytest.raises(StepFailed) as e:
            self.sync(world, **how).run(Ctx(world.bao))
        assert not e.value.landed and ES.path not in self.patches(world)
        return e.value.error

    def test_it_is_an_activator_on_srvk8sdev_with_one_target(self):
        world = World()
        step = self.sync(world)
        assert (step.id, step.title) == (
            "eso.sync:dev:app-prd/app-token",
            "sync ExternalSecret app-prd/app-token on dev",
        )
        assert step.mutates and step.activator and step.undo is None
        assert (step.type, step.vms, step.estimate) == (EsoSync.type, (DEV_VM,), EsoSync.estimate)
        assert step.unanswered(client(world.bao)) is None
        world.dev.off = True
        assert step.unanswered(client(world.bao)).startswith("dev does not answer")

    def test_it_asks_with_a_dry_run_until_dev_takes_the_write_then_syncs(self):
        world = self.world()
        world.dev.eso_webhook_up = 25
        ctx = Ctx(world.bao)
        assert self.sync(world).run(ctx) == "synced, Ready"
        assert self.patches(world) == [*[DRY_RUN] * 4, ES.path] and world.dev.syncs == 1
        assert ctx.progressed[:3] == [f"PATCH {DRY_RUN}: HTTP 500: failed calling webhook"] * 3

    def test_a_dev_that_does_not_take_it_within_15_minutes_fails_it_not_landed(self):
        world = self.world()
        world.dev.eso_webhook_up = 10_000
        assert self.unlanded(world) == (
            f"dev took no write of ExternalSecret app-prd/app-token within 15 min: PATCH "
            f"{DRY_RUN}: HTTP 500: failed calling webhook"
        )
        assert 900 <= world.dev.now < 920

    def test_one_dev_does_not_have_counts_as_done_unless_it_is_required(self):
        world = World()
        done = "does not exist: nothing to sync, counted as done"
        assert self.sync(world).run(Ctx(world.bao)) == done
        assert self.unlanded(world, required=True) == (
            "ExternalSecret app-prd/app-token does not exist"
        )
        assert world.dev.now == 0

    def test_every_failure_before_the_write_reports_that_it_did_not_land(self):
        broken = self.world(held={DEV_WRITE_KEY: kubeconfig({"prd": "SECRET"})})
        assert self.unlanded(broken) == f"{DEV_WHAT} holds a kubeconfig without cluster dev"
        refused = self.world()
        refused.dev.refused["PATCH", ES.path] = 403
        assert self.unlanded(refused) == f"PATCH {DRY_RUN}: HTTP 403: no"
        assert refused.dev.now == 0
        unread = self.world()
        unread.dev.refused["GET", ES.path] = 500
        assert self.unlanded(unread) == f"GET {ES.path}: HTTP 500: no"

    def test_a_failure_of_the_write_itself_may_have_landed(self):
        world = self.world()
        found = EsoSync.find

        def lost(step):
            world.dev.refused["PATCH", ES.path] = 500
            return found(step)

        with pytest.MonkeyPatch.context() as patch, pytest.raises(KubeError, match="HTTP 500"):
            patch.setattr(EsoSync, "find", lost)
            self.sync(world).run(Ctx(world.bao))
