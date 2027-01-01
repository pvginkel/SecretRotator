"""The dev cluster, as a step of any kind reaches it (design R112): with the dev write token the
KubeCoder catalog holds, at the apiserver and CA its kubeconfig names, the rotator having no
identity of its own there. dev is off by default: a step on it is on its VM (Step.vms), which the
plan starts when it is off (vmsteps). The one step there that more than one kind takes is here too,
the eso.sync of an ExternalSecret, which waits until a dev that just booted takes it (DevSync)."""

import ssl
from collections.abc import Callable

from secret_rotator import exchange
from secret_rotator.cluster import Cluster, Ref
from secret_rotator.k8ssteps import FORCE_SYNC, EsoSync
from secret_rotator.kube import Kube, KubeError, Unanswered
from secret_rotator.kubeconfig import access
from secret_rotator.model import Context, Step, StepFailed, not_landed, wait
from secret_rotator.openbao import OpenBao
from secret_rotator.vmsteps import BOOT_BOUND, BOOT_POLL, DEV_VM

DEV = "dev"
# kubecoder-rw on dev, bound to edit cluster-wide: its kubeconfig names dev's apiserver by the
# address no cluster read yields (KubeCoder docs/operations/cluster-identity-remint.md).
DEV_WRITE = ("eso/prd/kubecoder/prd/catalog", "kubeconfig-dev-write")
# A request any client may make, which an apiserver that is up answers.
VERSION = "/version"


def held(bao: OpenBao, leaf: str, key: str) -> str:
    """What the leaf's key holds now."""
    version = bao.read(leaf)
    value = None if version is None else version.data.get(key)
    if not value:
        raise StepFailed(f"{leaf}#{key} holds nothing")
    return value


def connect(token: str, server: str, ca: str) -> Kube:
    """A client of the apiserver at server, whose certificate the CA (PEM) signs. MicroK8s makes
    its CA without a key usage extension, which Python's strict check refuses. Without that check
    the CA and the address are verified all the same."""
    context = ssl.create_default_context(cadata=ca)
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return Kube(token, server, exchange.opener(context))


class Dev:
    """dev, through a client of what the catalog's dev write kubeconfig holds when the step runs:
    the plan of that key reaches dev with the old token until its kv.write and with the new one
    after it, the old one again once a rollback has undone the write."""

    name = DEV
    vm = DEV_VM

    def __init__(self, connect: Callable[[str, str, str], Kube]):
        self.connect = connect  # a client from its token, apiserver and CA

    def kube(self, bao: OpenBao) -> Kube:
        leaf, key = DEV_WRITE
        server, ca, token = access(held(bao, leaf, key), DEV, f"{leaf}#{key}")
        return self.connect(token, server, ca)

    def unanswered(self, bao: OpenBao) -> str | None:
        """Why dev does not answer: no connection to its apiserver. A refusal, of the token or
        of TLS, is an answer."""
        kube = self.kube(bao)
        try:
            kube.call("GET", VERSION)
        except Unanswered as e:
            return f"{DEV} does not answer at {kube.addr}: {e}"
        except KubeError:
            return None
        return None


class DevSync(Step):
    """The eso.sync of an ExternalSecret on dev. external-secrets' webhook must answer for a write
    of an ExternalSecret, and just after a boot of dev it does not yet: the sync first waits until
    dev takes one, as a dry run, within BOOT_BOUND. Every failure before the write itself reports
    that it did not land. required: the ExternalSecret must exist, as EsoSync has it."""

    type = EsoSync.type
    mutates = True
    activator = True
    estimate = EsoSync.estimate

    def __init__(self, dev: Dev, es: Ref, *, required: bool = False):
        super().__init__(f"eso.sync:{dev.name}:{es}", f"sync ExternalSecret {es} on {dev.name}")
        self.dev = dev
        self.es = es
        self.required = required
        self.vms = (dev.vm,)

    def unanswered(self, bao: OpenBao) -> str | None:
        return self.dev.unanswered(bao)

    def _refused(self, kube: Kube) -> str | None:
        """Why dev does not take a write of the ExternalSecret yet: the apiserver answers a webhook
        that does not answer it with a 500. None when it takes one, or holds no such object."""
        write = {"metadata": {"annotations": {FORCE_SYNC: "dry run"}}}
        try:
            kube.merge_patch(f"{self.es.path}?dryRun=All", write)
        except KubeError as e:
            if e.status == 404:
                return None
            if e.status is None or e.status < 500:
                raise
            return str(e)
        return None

    def run(self, ctx: Context) -> str:
        try:
            kube = self.dev.kube(ctx.bao)
            wait(
                kube,
                ctx,
                BOOT_BOUND,
                BOOT_POLL,
                lambda: self._refused(kube),
                f"{self.dev.name} took no write of ExternalSecret {self.es}",
            )
            sync = EsoSync(Cluster(kube), self.es, required=self.required)
            found = sync.find()
        except Exception as e:
            raise not_landed(e) from e
        return sync.sync(ctx, found)
