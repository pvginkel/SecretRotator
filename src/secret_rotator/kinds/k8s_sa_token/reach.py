"""The clusters a k8s-sa-token key's tokens are on, and how a step reaches prd: through the
rotator's running client, under its own identity. dev is the core's (devcluster)."""

from secret_rotator.cluster import Cluster
from secret_rotator.devcluster import DEV
from secret_rotator.kube import Kube
from secret_rotator.openbao import OpenBao

PRD = "prd"
CLUSTERS = (DEV, PRD)  # in the order a plan mints, proves and deletes on them


class Prd:
    """prd, through the rotator's running client: a switch of its token lasts the rest of the
    run."""

    name = PRD
    vm = None

    def __init__(self, cluster: Cluster):
        self.cluster = cluster

    def kube(self, bao: OpenBao) -> Kube:
        return self.cluster.kube

    def unanswered(self, bao: OpenBao) -> str | None:
        return None
