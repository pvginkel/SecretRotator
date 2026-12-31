"""The approle kind (design §6) over the seed's rows (catalog § rotator/): its args; its plans, one
per delivery; the mint's expiry, which kv.stamp writes as the key's expires_at; the proving login;
each delivery run, failed and rolled back; the destroy of the accessor the consumer held before,
told apart or refused; and eso-dev, whose Secret is on the dev cluster: srvk8sdev started for it,
dev's external-secrets restarted and synced before the old secret_id ends, and every failure before
that rolled back. OpenBao's AppRole answers are those witnessed on OpenBao 2.5.4."""

import base64
import itertools
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from fake_cluster import (
    FakeCluster,
    compliant_objects,
    externalsecret,
    pod_spec,
    secret,
    token_in,
    token_secret,
    workload,
)
from fake_jenkins import APPROLE as JENKINS_CREDENTIAL
from fake_jenkins import CREDENTIALS, FakeJenkins
from fake_openbao import approle
from fake_pve import FakePve, FakeVm
from fake_telegram import CHAT, FakeTelegram
from fake_telegram import TOKEN as BOT
from fake_youtrack import TAG, FakeYouTrack
from fake_youtrack import TOKEN as JEEVES
from fixtures import edit, fields_of
from plans import NOW, Recorder, client, fake_of, lock, put_state, run_state, state_of
from test_activation import ticking
from test_k8s_sa_token import CATALOG, DEV_ADDR, DEV_WRITE_KEY, NS, RW, RW_SECRET, kubeconfig
from test_kinds import KINDS

from secret_rotator import annotate as ann
from secret_rotator import nightly
from secret_rotator.ansiblesteps import Ansible
from secret_rotator.audit import audit
from secret_rotator.cluster import Cluster
from secret_rotator.contract import MARKER_VALUE
from secret_rotator.executor import Abandon, AbortRefused, Executor, Outcome
from secret_rotator.jenkins import credential_path
from secret_rotator.k8ssteps import K8sRollout
from secret_rotator.kinds.approle import AppRole
from secret_rotator.kinds.approle.steps import NEW, OLD, SECRET, DestroyOldAccessor, Mint
from secret_rotator.kube import Kube
from secret_rotator.model import Action, StepFailed, expiry_name, value_name
from secret_rotator.opsteps import ShowRequest
from secret_rotator.plan import PlanError, make
from secret_rotator.switches import Switches
from secret_rotator.telegram import Telegram
from secret_rotator.vmsteps import DEV_VM, Pve
from secret_rotator.youtrack import YouTrack

FAKE_PLAYBOOK = str(Path(__file__).with_name("fake_ansible_playbook.py"))
SEED = ann.load_seed(ann.DEFAULT_SEED)
ROTATOR = "iac/rotator-approle"  # kv
ESO = "rotator/approle/eso"  # k8s_secret=external-secrets-prd/openbao-eso-approle
ESO_DEV = "rotator/approle/eso-dev"  # k8s_secret=dev:external-secrets-prd/openbao-eso-approle
JENKINS = "rotator/approle/jenkins"  # jenkins_credential=<the Vault plugin's credential id>
BACKUP = "rotator/approle/backup"  # playbook
IAC_AGENT = "rotator/approle/iac-agent"  # manual, 90d
ADMIN = "rotator/approle/openbao-admin"  # manual, 90d
ESO_SECRET = ("external-secrets-prd", "openbao-eso-approle")
ESO_DEPLOYMENT = "external-secrets-prd/deployment/external-secrets-prd"
DEV_ES = ("ceph-csi-rbd-prd", "csi-rbd-secret")
DEV_ES_PATH = "/apis/external-secrets.io/v1/namespaces/{}/externalsecrets/{}".format(*DEV_ES)
DEV_START = f"vm.start:{DEV_VM}"
DEV_SECRET = f"approle.k8s_secret:dev:{'/'.join(ESO_SECRET)}"
DEV_ROLLOUT = f"k8s.rollout:dev:{ESO_DEPLOYMENT}"
DEV_SYNC = f"eso.sync:dev:{'/'.join(DEV_ES)}"
OLD_DEV = {"SECRET-old-eso-dev": "accessor-old-eso-dev"}  # the role's live secret_ids before
BOOT = 180  # seconds srvk8sdev's apiserver takes to answer once it is started
MARKED = f"{MARKER_VALUE}; rotated 2026-10-05T04:30:00+00:00"
# NOW plus the ttl, as a UTC date: OpenBao reports it as the previous evening in its host's zone.
IN_90_DAYS, IN_360_DAYS = "2027-01-03", "2027-09-30"


def expiry(bao, leaf):
    """The expires_at of the leaf's secret_id entry; None when it has none."""
    return fields_of(bao.meta(leaf), "secret_id").get("expires_at")


def seed_store():
    return ann.offline_store(Path(str(ann.DEFAULT_KEYS)), SEED, lambda line: None)


def roles():
    """Each AppRole with the secret_id its consumer holds, old-<role>; rotator and eso also with
    a stray one no consumer holds."""
    found = {
        r: approle(f"role-id-of-{r}", **{f"SECRET-old-{r}": f"accessor-old-{r}"})
        for r in ("backup", "eso", "eso-dev", "iac-agent", "jenkins", "openbao-admin")
    }
    for r in ("rotator", "eso"):
        found[r] = approle(
            f"role-id-of-{r}",
            **{f"SECRET-old-{r}": f"accessor-old-{r}", f"SECRET-stray-{r}": f"accessor-stray-{r}"},
        )
    return found


def bao_of(store):
    data = {path: {"secret_id": MARKER_VALUE} for path in SEED.markers if path in store}
    data[ROTATOR] = {"role_id": "role-id-of-rotator", "secret_id": "SECRET-old-rotator"}
    data["rotator/jenkins"] = dict(CREDENTIALS)
    bao = fake_of(store, data)
    bao.approles = roles()
    return bao


def cluster_fake():
    return FakeCluster(
        [
            *compliant_objects(),
            ("secrets", secret(*ESO_SECRET, role_id="role-id-of-eso", secret_id="SECRET-old-eso")),
            (
                "deployments",
                workload("Deployment", "external-secrets-prd", "external-secrets-prd", pod_spec()),
            ),
        ]
    )


class World:
    """The seed's store on the fake OpenBao, and the cluster, Jenkins and Ansible a plan reaches."""

    def __init__(self, tmp_path, scenario="ok", store=None):
        self.store = store or seed_store()
        self.bao = bao_of(self.store)
        self.cluster = cluster_fake()
        self.jenkins = FakeJenkins()
        self.tmp_path = tmp_path
        self.ansible = Ansible(tmp_path, (sys.executable, FAKE_PLAYBOOK, scenario))
        self.kinds = KINDS
        self.pve = None

    def plan(self, leaf, *, cluster=True):
        return make(
            self.kinds,
            leaf,
            "approle",
            ["secret_id"],
            audit(self.store),
            Cluster(self.cluster.kube()) if cluster else None,
            jenkins=self.jenkins.jenkins(),
            ansible=self.ansible,
            pve=self.pve,
        )

    def executor(self, leaf, *answers, credential_leaf=None):
        """credential_leaf: the leaf the run's client logs in with, as the CLI's does."""
        self.recorder = Recorder(*answers)
        bao = client(self.bao)
        bao.credential_leaf = credential_leaf
        return Executor(
            bao,
            self.plan(leaf),
            self.recorder,
            lock(self.bao),
            state=run_state(self.bao),
            dry_run=False,
            clock=ticking(),
        )

    def run(self, leaf, *answers):
        return self.executor(leaf, *answers).run()

    def live(self, role):
        return self.bao.live(role)

    def minted(self, role):
        """The ttls the mints asked for."""
        return [
            body["ttl"]
            for method, path, _, body, _ in self.bao.requests
            if (method, path) == ("POST", f"auth/approle/role/{role}/secret-id")
        ]

    def secret_value(self):
        obj = self.cluster.get("secrets", *ESO_SECRET)
        return base64.b64decode(obj["data"]["secret_id"]).decode()

    def texts(self):
        """Every detail, error and technical text the run reported."""
        return [
            text
            for e in self.recorder.events
            for text in (
                getattr(e, "detail", ""),
                getattr(e, "error", ""),
                getattr(e, "technical", ""),
            )
        ]


def ids(plan):
    return [s.id for s in plan.steps]


class TestTheArgs:
    def test_every_approle_row_of_the_seed_is_accepted(self):
        rows = [
            leaf.default for leaf in SEED.leaves.values() if leaf.default.get("kind") == "approle"
        ]
        assert len(rows) == 7
        for row in rows:
            assert AppRole().args_problems(row["args"]) == [], row

    @pytest.mark.parametrize(
        ("args", "problem"),
        [
            ({}, "role: not an AppRole name"),
            ({"role": "eso"}, "delivery: not kv, k8s_secret=<namespace>/<name>"),
            ({"role": "a/b", "delivery": "kv"}, "role: not an AppRole name"),
            ({"role": "eso", "delivery": "vault"}, "delivery: not kv"),
            ({"role": "eso", "delivery": "k8s_secret=Bad/Name"}, "delivery: not kv"),
            ({"role": "eso", "delivery": "k8s_secret=only-a-name"}, "delivery: not kv"),
            ({"role": "eso-dev", "delivery": "k8s_secret=dev:only-a-name"}, "delivery: not kv"),
            ({"role": "eso-dev", "delivery": "k8s_secret=prd:a/b"}, "delivery: not kv"),
            ({"role": "eso", "delivery": "k8s_secret=dev:a/b"}, "only the eso-dev role's Secret"),
            ({"role": "jenkins", "delivery": "jenkins_credential= "}, "delivery: not kv"),
            ({"role": "iac-agent", "delivery": "manual="}, "delivery: not kv"),
            ({"role": "eso", "delivery": "playbook"}, "playbook delivers the backup role's"),
            ({"role": "eso", "delivery": "kv", "ttl": "1h"}, "ttl: not one of approle's"),
        ],
    )
    def test_args_it_cannot_use_are_named(self, args, problem):
        problems = AppRole().args_problems(args)
        assert any(p.startswith(problem) or problem in p for p in problems), problems


class TestThePlans:
    @pytest.mark.parametrize(
        ("leaf", "delivery"),
        [
            (ROTATOR, ["kv.write"]),
            (
                ESO,
                [
                    "approle.k8s_secret:external-secrets-prd/openbao-eso-approle",
                    "kv.write",
                    f"k8s.rollout:{ESO_DEPLOYMENT}",
                ],
            ),
            (JENKINS, [f"jenkins.credential:{JENKINS_CREDENTIAL}", "kv.write"]),
            (BACKUP, ["ansible.run:openbao-backup-secret-id", "kv.write"]),
            (IAC_AGENT, [f"operator.show:{SECRET}", "kv.write"]),
            (ADMIN, [f"operator.show:{SECRET}", "kv.write"]),
        ],
    )
    def test_mint_login_delivery_write_activation_then_the_destroy_and_the_stamp(
        self, tmp_path, leaf, delivery
    ):
        plan = World(tmp_path).plan(leaf)
        marker = [] if leaf == ROTATOR else ["approle.marker:secret_id"]
        assert ids(plan) == [
            *marker,
            "approle.mint",
            "approle.login",
            *delivery,
            "approle.destroy_old_accessor",
            "kv.stamp",
        ]

    def test_only_a_manual_delivery_needs_the_operator(self, tmp_path):
        world = World(tmp_path)
        needs = {leaf: world.plan(leaf).needs_operator for leaf in (ROTATOR, ESO, JENKINS, BACKUP)}
        assert needs == dict.fromkeys(needs, False)
        assert world.plan(IAC_AGENT).needs_operator and world.plan(ADMIN).needs_operator

    @pytest.mark.parametrize(
        ("leaf", "days"), [(ROTATOR, 90), (ESO, 90), (JENKINS, 90), (BACKUP, 90), (ADMIN, 360)]
    )
    def test_the_expiry_is_four_times_the_interval_and_never_less_than_90_days(
        self, tmp_path, leaf, days
    ):
        mint = World(tmp_path).plan(leaf).steps[0 if leaf == ROTATOR else 1]
        assert mint.id == "approle.mint" and mint.days == days

    def test_a_key_that_rotates_never_has_no_plan(self, tmp_path):
        world = World(tmp_path)
        edit(world.store[ESO].meta, "secret_id", interval="never", notes="on hold")
        with pytest.raises(PlanError, match="secret_id rotates never"):
            world.plan(ESO)

    def test_offline_the_k8s_secret_delivery_has_no_plan(self, tmp_path):
        with pytest.raises(PlanError, match="writes Secret external-secrets-prd/openbao-eso"):
            World(tmp_path).plan(ESO, cluster=False)

    def test_args_the_kind_refuses_refuse_the_plan(self, tmp_path):
        world = World(tmp_path)
        edit(world.store[ESO].meta, "secret_id", args={"role": "eso", "delivery": "playbook"})
        with pytest.raises(PlanError, match="rotation_secret_id args: delivery: playbook delivers"):
            world.plan(ESO)

    def test_the_ask_and_the_description_say_who_does_what(self, tmp_path):
        world = World(tmp_path)
        agent, eso = world.plan(IAC_AGENT), world.plan(ESO)
        assert agent.ask == "put the new iac-agent secret_id in place"
        assert agent.description == (
            "The tool mints a new iac-agent secret_id that expires in 360 days and logs in with "
            "it. You put it in place: Paste it as OPENBAO_SECRET_ID in srviac "
            "/etc/iac/secrets.yaml. The tool records the rotation on this marker leaf, then "
            "destroys the one its consumer held before."
        )
        assert eso.ask == ""
        assert eso.description == (
            "The tool mints a new eso secret_id that expires in 90 days, logs in with it, writes "
            "it into Secret external-secrets-prd/openbao-eso-approle and activates what reads it, "
            "then destroys the one Secret external-secrets-prd/openbao-eso-approle held before."
        )


class TestTheRuns:
    def test_kv_writes_the_leaf_and_destroys_the_secret_id_it_held(self, tmp_path):
        world = World(tmp_path)
        assert world.run(ROTATOR) is Outcome.DONE
        (new,) = set(world.live("rotator")) - {"SECRET-old-rotator", "SECRET-stray-rotator"}
        assert world.bao.data(ROTATOR) == {"role_id": "role-id-of-rotator", "secret_id": new}
        # The leaf told which one the consumer held: the stray is no business of this plan.
        assert set(world.live("rotator")) == {new, "SECRET-stray-rotator"}
        assert world.minted("rotator") == ["2160h"]
        assert expiry(world.bao, ROTATOR) == IN_90_DAYS
        assert state_of(world.bao, ROTATOR).stamps == {"secret_id": "2026-10-05"}
        assert not any(new in text for text in world.texts())

    def test_k8s_secret_writes_the_secret_rolls_eso_and_destroys_the_one_it_held(self, tmp_path):
        world = World(tmp_path)
        assert world.run(ESO) is Outcome.DONE
        new = world.secret_value()
        assert set(world.live("eso")) == {new, "SECRET-stray-eso"}
        assert world.cluster.get("secrets", *ESO_SECRET)["data"]["role_id"] == (
            base64.b64encode(b"role-id-of-eso").decode()
        )
        rolled = world.cluster.get("deployments", "external-secrets-prd", "external-secrets-prd")
        assert rolled["metadata"]["generation"] == 2
        assert world.bao.data(ESO) == {"secret_id": MARKED}
        assert expiry(world.bao, ESO) == IN_90_DAYS

    def test_jenkins_credential_updates_it_and_destroys_the_role_s_only_other_one(self, tmp_path):
        world = World(tmp_path)
        assert world.run(JENKINS) is Outcome.DONE
        (new,) = world.live("jenkins")
        assert (
            new.startswith("SECRET-jenkins-new") and world.jenkins.secret(JENKINS_CREDENTIAL) == new
        )
        assert world.bao.data(JENKINS) == {"secret_id": MARKED}

    def test_a_role_whose_consumer_cannot_be_told_apart_fails_before_anything_is_minted(
        self, tmp_path
    ):
        world = World(tmp_path)
        world.bao.approles["jenkins"]["secret_ids"]["SECRET-stray"] = {"accessor": "a-2", "ttl": 0}
        executor = world.executor(JENKINS)
        assert executor.run() is Outcome.FAILED
        (failure,) = world.recorder.failures()
        assert failure.step.id == "approle.mint"
        assert failure.error == (
            f"AppRole jenkins has 2 secret_ids, and which one Jenkins credential "
            f"{JENKINS_CREDENTIAL} holds cannot be read: destroy the ones no consumer holds first"
        )
        assert world.minted("jenkins") == []
        assert executor.abort() is Outcome.ROLLED_BACK
        assert len(world.live("jenkins")) == 2 and expiry(world.bao, JENKINS) is None
        assert world.bao.data(JENKINS) == {"secret_id": MARKER_VALUE}

    def test_playbook_hands_the_new_secret_id_over_in_its_extra_vars_file(self, tmp_path):
        world = World(tmp_path)
        assert world.run(BACKUP) is Outcome.DONE
        (new,) = world.live("backup")
        report = json.loads((tmp_path / "report.json").read_text())
        assert report["extra_vars"] == {"openbao_backup_secret_id": new}
        assert report["argv"][:3] == [
            "playbooks/openbao-backup-secret-id.yml",
            "--tags",
            "openbao_backup_secret_id",
        ]
        assert new not in " ".join(report["argv"])

    def test_a_failed_playbook_cannot_be_rolled_back(self, tmp_path):
        world = World(tmp_path, "failed")
        executor = world.executor(BACKUP)
        assert executor.run() is Outcome.FAILED
        with pytest.raises(AbortRefused, match="previous backup secret_id is not known"):
            executor.abort()
        assert "SECRET-old-backup" in world.live("backup")

    def test_a_playbook_that_changed_no_host_is_rolled_back(self, tmp_path):
        world = World(tmp_path, "unchanged")
        executor = world.executor(BACKUP)
        assert executor.run() is Outcome.FAILED
        assert executor.abort_blocker() is None
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.live("backup") == {"SECRET-old-backup": "accessor-old-backup"}
        assert world.bao.data(BACKUP) == {"secret_id": MARKER_VALUE}

    def test_a_retry_that_changed_no_host_cannot_roll_back_a_run_that_did(self, tmp_path):
        world = World(tmp_path, "failed")
        assert world.run(BACKUP) is Outcome.FAILED
        minted = world.live("backup")
        world.ansible = Ansible(tmp_path, (sys.executable, FAKE_PLAYBOOK, "unchanged"))
        executor = world.executor(BACKUP)
        assert executor.run() is Outcome.FAILED
        with pytest.raises(AbortRefused, match="previous backup secret_id is not known"):
            executor.abort()
        assert world.live("backup") == minted

    def test_a_jenkins_credential_write_jenkins_refused_is_rolled_back(self, tmp_path):
        world = World(tmp_path)
        world.jenkins.refused["POST", f"{credential_path(JENKINS_CREDENTIAL)}/config.xml"] = 403
        executor = world.executor(JENKINS)
        assert executor.run() is Outcome.FAILED
        (failure,) = world.recorder.failures()
        assert failure.step.id == f"jenkins.credential:{JENKINS_CREDENTIAL}"
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.live("jenkins") == {"SECRET-old-jenkins": "accessor-old-jenkins"}
        assert world.jenkins.secret(JENKINS_CREDENTIAL) == "SECRET-old-secret-id"
        assert world.bao.data(JENKINS) == {"secret_id": MARKER_VALUE}

    def test_a_retry_that_never_reached_jenkins_cannot_roll_back_a_write_of_unknown_outcome(
        self, tmp_path
    ):
        world = World(tmp_path)
        config = f"{credential_path(JENKINS_CREDENTIAL)}/config.xml"
        world.jenkins.refused["POST", config] = 502
        assert world.run(JENKINS) is Outcome.FAILED
        minted = world.live("jenkins")
        world.jenkins.refused = {("GET", config): 503}
        executor = world.executor(JENKINS)
        assert executor.run() is Outcome.FAILED
        with pytest.raises(AbortRefused):
            executor.abort()
        assert world.live("jenkins") == minted

    def test_manual_shows_the_new_secret_id_and_records_the_rotation(self, tmp_path):
        world = World(tmp_path)
        assert world.run(IAC_AGENT, {}) is Outcome.DONE
        (new,) = world.live("iac-agent")
        ((step, request),) = world.recorder.asked
        assert step == f"operator.show:{SECRET}" and isinstance(request, ShowRequest)
        assert request.value == new
        assert (
            request.instruction == "Paste it as OPENBAO_SECRET_ID in srviac /etc/iac/secrets.yaml"
        )
        assert world.minted("iac-agent") == ["8640h"]
        assert expiry(world.bao, IAC_AGENT) == IN_360_DAYS
        assert world.bao.data(IAC_AGENT) == {"secret_id": MARKED}

    def test_aborted_at_the_show_the_new_secret_id_is_destroyed_and_the_expiry_left_as_it_was(
        self, tmp_path
    ):
        world = World(tmp_path)
        edit(world.bao.leaves[IAC_AGENT]["meta"], "secret_id", expires_at="2026-12-01")
        assert world.run(IAC_AGENT, Abandon.ABORT) is Outcome.ROLLED_BACK
        assert world.live("iac-agent") == {"SECRET-old-iac-agent": "accessor-old-iac-agent"}
        assert expiry(world.bao, IAC_AGENT) == "2026-12-01"
        assert world.bao.data(IAC_AGENT) == {"secret_id": MARKER_VALUE}

    def test_once_put_in_place_a_manual_delivery_cannot_be_aborted(self, tmp_path):
        world = World(tmp_path)
        world.bao.refuse["PATCH", f"kv/data/{ADMIN}"] = 403
        executor = world.executor(ADMIN, {})
        assert executor.run() is Outcome.FAILED
        with pytest.raises(AbortRefused, match="new openbao-admin secret_id is in place"):
            executor.abort()

    def test_a_refused_login_stops_before_the_delivery_and_rolls_back(self, tmp_path):
        world = World(tmp_path)
        world.bao.refused_logins.add("rotator")
        executor = world.executor(ROTATOR)
        assert executor.run() is Outcome.FAILED
        (failure,) = world.recorder.failures()
        assert failure.step.id == "approle.login"
        assert failure.error.startswith("the login as rotator with the new secret_id is refused")
        assert world.bao.data(ROTATOR)["secret_id"] == "SECRET-old-rotator"
        assert executor.abort() is Outcome.ROLLED_BACK
        assert set(world.live("rotator")) == {"SECRET-old-rotator", "SECRET-stray-rotator"}
        assert expiry(world.bao, ROTATOR) is None

    def test_a_read_refused_after_the_write_of_its_own_leaf_rolls_the_old_secret_id_back(
        self, tmp_path
    ):
        world = World(tmp_path)
        executor = world.executor(ROTATOR, credential_leaf=ROTATOR)
        read, patch = world.bao.get_data, world.bao.patch_data

        def refused_once(*args):
            world.bao.get_data = read
            return world.bao.answer(403, {"errors": ["permission denied"]})

        def patch_data(*args):
            landed = patch(*args)
            world.bao.patch_data, world.bao.get_data = patch, refused_once
            return landed

        world.bao.patch_data = patch_data
        assert executor.run() is Outcome.FAILED
        (failure,) = world.recorder.failures()
        assert failure.step.id == "kv.write"
        assert world.bao.data(ROTATOR)["secret_id"].startswith("SECRET-rotator-new")
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.bao.data(ROTATOR)["secret_id"] == "SECRET-old-rotator"
        assert set(world.live("rotator")) == {"SECRET-old-rotator", "SECRET-stray-rotator"}

    def test_a_rollback_puts_the_secret_back_and_rolls_eso_again(self, tmp_path):
        world = World(tmp_path)
        world.cluster.stuck.add("external-secrets-prd/external-secrets-prd")
        executor = world.executor(ESO)
        assert executor.run() is Outcome.FAILED
        assert world.recorder.failures()[0].step.id == f"k8s.rollout:{ESO_DEPLOYMENT}"
        world.cluster.stuck.clear()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.secret_value() == "SECRET-old-eso"
        assert set(world.live("eso")) == {"SECRET-old-eso", "SECRET-stray-eso"}
        rolled = world.cluster.get("deployments", "external-secrets-prd", "external-secrets-prd")
        assert rolled["metadata"]["generation"] == 3  # the rollout, then its re-run
        assert world.bao.data(ESO) == {"secret_id": MARKER_VALUE}

    def test_the_mount_s_cap_is_the_expiry_recorded(self, tmp_path):
        world = World(tmp_path)
        edit(world.store[IAC_AGENT].meta, "secret_id", interval="120d")
        assert world.run(IAC_AGENT, {}) is Outcome.DONE
        assert world.minted("iac-agent") == ["11520h"]
        assert expiry(world.bao, IAC_AGENT) == IN_360_DAYS

    def test_a_marker_leaf_that_holds_a_credential_is_not_overwritten(self, tmp_path):
        world = World(tmp_path)
        world.bao.leaves[JENKINS]["data"] = {"secret_id": "SECRET-a-real-secret-id"}
        assert world.run(JENKINS) is Outcome.FAILED
        assert world.recorder.failures()[0].step.id == "approle.marker:secret_id"
        assert world.minted("jenkins") == []


class DevCluster(FakeCluster):
    """dev, whose external-secrets logs in to OpenBao with the secret_id its Secret held when its
    pod started: a sync succeeds while that one is live. Its webhook answers for every write of an
    ExternalSecret, a dry run's too: until it is up, the apiserver refuses the write with a 500."""

    def __init__(self, bao):
        rw = token_secret(NS, RW_SECRET, RW)
        eso = workload("Deployment", "external-secrets-prd", "external-secrets-prd", pod_spec())
        held = {"role_id": "role-id-of-eso-dev", "secret_id": "SECRET-old-eso-dev"}
        super().__init__(
            [
                ("secrets", rw),
                ("secrets", secret(*ESO_SECRET, **held)),
                ("deployments", eso),
                ("externalsecrets", externalsecret(*DEV_ES)),
            ],
            addr=DEV_ADDR,
        )
        self.static = set()
        self.token = token_in(rw)
        self.bao = bao
        self.logins = []  # the secret_id each start of external-secrets' pod read
        self.start_eso()

    def held(self):
        return base64.b64decode(self.get("secrets", *ESO_SECRET)["data"]["secret_id"]).decode()

    def start_eso(self):
        self.logins.append(self.held())

    def roll_out(self, resource, obj):
        super().roll_out(resource, obj)
        self.start_eso()

    def eso_sync(self, es):
        refused = self.logins[-1] not in self.bao.live("eso-dev")
        self.eso_failing = {"/".join(DEV_ES)} if refused else set()
        super().eso_sync(es)

    def webhook(self, up):
        self.refused = {} if up else {("PATCH", DEV_ES_PATH): 500}


class DevWorld(World):
    """World with dev on srvk8sdev, which runs on pve, off unless running: a start has its apiserver
    answer BOOT seconds later, external-secrets started anew, and its webhook up `webhook` seconds
    after that. dev is reached with the dev write token the KubeCoder catalog holds."""

    def __init__(self, tmp_path, *, running=False, webhook=0):
        super().__init__(tmp_path)
        self.dev = DevCluster(self.bao)
        self.bao.leaves[CATALOG]["data"][DEV_WRITE_KEY] = kubeconfig({"dev": self.dev.token})
        self.webhook = webhook
        self.boots = True
        self.vm = FakeVm(DEV_VM, 919, "pve", "running", started=self.boot, stopped=self.halt)
        if not running:
            self.vm.status = "stopped"
            self.halt()
        self.pve_cluster = FakePve([self.vm])
        self.pve = Pve(self.pve_cluster, sleep=self.dev.sleep, clock=self.dev.clock)
        self.kinds = KINDS | {"approle": AppRole(self.connect)}

    def connect(self, token, server, ca):
        """dev's client, as devcluster.connect makes one."""
        return Kube(token, server, opener=self.dev, sleep=self.dev.sleep, clock=self.dev.clock)

    def boot(self):
        if self.boots:
            self.dev.later(BOOT, self.answer)

    def answer(self):
        self.dev.off = False
        self.dev.start_eso()
        self.dev.webhook(up=False)
        self.dev.later(self.webhook, lambda: self.dev.webhook(up=True))

    def halt(self):
        self.dev.off = True

    def failure(self):
        """The step that failed and its error."""
        (failed,) = self.recorder.failures()
        return failed.step.id, failed.error

    def generation(self):
        deployment = self.dev.get("deployments", "external-secrets-prd", "external-secrets-prd")
        return deployment["metadata"]["generation"]

    def reruns(self):
        """The steps the rollback ran again, in order."""
        lines = self.recorder.lines()
        return [step for what, step, action in lines if what == "ok" and action is Action.RERUN]

    def as_before(self):
        """The old secret_id is in dev's Secret and the role's only live one, the marker leaf holds
        what it held, and srvk8sdev is off."""
        assert self.dev.held() == "SECRET-old-eso-dev"
        assert self.live("eso-dev") == OLD_DEV
        assert self.bao.data(ESO_DEV) == {"secret_id": MARKER_VALUE}
        assert self.vm.status == "stopped"
        return True


class TestDev:
    def test_the_plan_starts_srvk8sdev_and_restarts_and_syncs_dev_before_the_destroy(
        self, tmp_path
    ):
        world = DevWorld(tmp_path)
        plan = world.plan(ESO_DEV)
        on, off = (DEV_VM,), ()
        assert [(s.id, s.vms) for s in plan.steps] == [
            (DEV_START, off),
            ("approle.marker:secret_id", off),
            ("approle.mint", on),
            ("approle.login", off),
            (DEV_SECRET, on),
            ("kv.write", off),
            (DEV_ROLLOUT, on),
            (DEV_SYNC, on),
            ("approle.destroy_old_accessor", off),
            ("kv.stamp", off),
        ]
        assert not plan.needs_operator and plan.steps[2].days == 90
        assert ids(world.plan(ESO_DEV, cluster=False)) == ids(plan)
        # The night asks prd for the health of every K8sRollout's target.
        assert not any(isinstance(s, K8sRollout) for s in plan.steps)

    def test_the_description_and_the_titles_say_dev(self, tmp_path):
        plan = DevWorld(tmp_path).plan(ESO_DEV)
        assert plan.ask == ""
        assert plan.description == (
            "The tool mints a new eso-dev secret_id that expires in 90 days, logs in with it, "
            "writes it into Secret external-secrets-prd/openbao-eso-approle on dev, restarts dev's "
            "external-secrets and has it sync an ExternalSecret, then destroys the one Secret "
            "external-secrets-prd/openbao-eso-approle on dev held before. It starts srvk8sdev "
            "first when it is off, and shuts it down again after."
        )
        assert [s.title for s in plan.steps if s.vms or "destroy" in s.id] == [
            "mint a new eso-dev secret_id that expires in 90 days",
            "write the new secret_id into Secret external-secrets-prd/openbao-eso-approle on dev",
            f"roll out {ESO_DEPLOYMENT} on dev",
            "sync ExternalSecret ceph-csi-rbd-prd/csi-rbd-secret on dev",
            "destroy the secret_id Secret external-secrets-prd/openbao-eso-approle on dev held "
            "before",
        ]

    def test_with_srvk8sdev_off_it_rotates_dev_s_login_and_shuts_it_down_again(self, tmp_path):
        world = DevWorld(tmp_path)
        assert world.run(ESO_DEV) is Outcome.DONE
        (new,) = world.live("eso-dev")
        assert new.startswith("SECRET-eso-dev-new") and world.dev.held() == new
        assert world.dev.get("secrets", *ESO_SECRET)["data"]["role_id"] == (
            base64.b64encode(b"role-id-of-eso-dev").decode()
        )
        assert world.dev.logins[-1] == new and (world.generation(), world.dev.syncs) == (2, 1)
        # The marker step is the plan's second, a second after vm.start.
        assert world.bao.data(ESO_DEV) == {"secret_id": MARKED.replace(":30:00", ":30:01")}
        assert expiry(world.bao, ESO_DEV) == IN_90_DAYS
        assert state_of(world.bao, ESO_DEV).stamps == {"secret_id": "2026-10-05"}
        assert world.pve_cluster.commands() == [("pve", "start"), ("pve", "shutdown")]
        assert world.vm.status == "stopped"
        # prd's Secret of the same name is no business of this plan.
        assert world.cluster.requests == [] and "SECRET-old-eso" in world.live("eso")
        assert not any(s in text for text in world.texts() for s in (new, *OLD_DEV))

    def test_the_old_secret_id_lives_until_dev_has_restarted_and_synced(self, tmp_path):
        world = DevWorld(tmp_path)
        seen = []
        approle_api = world.bao.approle

        def spied(method, name, what, body):
            if what == "secret-id-accessor/destroy":
                seen.append((body["secret_id_accessor"], world.generation(), world.dev.syncs))
            return approle_api(method, name, what, body)

        world.bao.approle = spied
        assert world.run(ESO_DEV) is Outcome.DONE
        assert seen == [("accessor-old-eso-dev", 2, 1)]

    def test_a_running_srvk8sdev_is_left_running(self, tmp_path):
        world = DevWorld(tmp_path, running=True)
        assert world.run(ESO_DEV) is Outcome.DONE
        assert world.pve_cluster.commands() == [] and world.vm.status == "running"

    def test_after_a_boot_it_waits_for_external_secrets_pods(self, tmp_path):
        world = DevWorld(tmp_path, webhook=700)
        world.dev.rollout_lag = 400
        assert world.run(ESO_DEV) is Outcome.DONE
        (new,) = world.live("eso-dev")
        assert world.dev.held() == world.dev.logins[-1] == new
        assert world.dev.now >= BOOT + 700
        writes = [path for path, _ in world.dev.patches() if path.startswith(DEV_ES_PATH)]
        assert set(writes[:-1]) == {f"{DEV_ES_PATH}?dryRun=All"} and len(writes) > 2
        assert writes[-1] == DEV_ES_PATH and world.dev.syncs == 1

    @pytest.mark.parametrize(
        ("gone", "failed", "restarts"),
        [
            (
                ("deployments", "external-secrets-prd", "external-secrets-prd"),
                (DEV_ROLLOUT, f"{ESO_DEPLOYMENT} does not exist"),
                [],
            ),
            (
                ("externalsecrets", *DEV_ES),
                (DEV_SYNC, f"ExternalSecret {'/'.join(DEV_ES)} does not exist"),
                [DEV_ROLLOUT],
            ),
        ],
    )
    def test_a_target_dev_does_not_have_fails_it_with_the_old_secret_id_alive(
        self, tmp_path, gone, failed, restarts
    ):
        world = DevWorld(tmp_path)
        del world.dev.objects[gone]
        executor = world.executor(ESO_DEV)
        assert executor.run() is Outcome.FAILED
        assert world.failure() == failed
        assert OLD_DEV.items() < world.live("eso-dev").items()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.as_before() and world.reruns() == restarts

    def test_a_sync_that_fails_is_rolled_back_and_dev_syncs_with_the_old_secret_id(self, tmp_path):
        world = DevWorld(tmp_path)
        broken = world.dev.eso_sync

        def refused(es):
            world.dev.eso_sync = broken
            world.dev.eso_failing = {"/".join(DEV_ES)}
            FakeCluster.eso_sync(world.dev, es)

        world.dev.eso_sync = refused
        executor = world.executor(ESO_DEV)
        assert executor.run() is Outcome.FAILED
        assert world.failure() == (
            DEV_SYNC,
            "ceph-csi-rbd-prd/csi-rbd-secret did not sync within 2 min: could not get secret data "
            "from provider",
        )
        assert OLD_DEV.items() < world.live("eso-dev").items()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.as_before() and world.reruns() == [DEV_ROLLOUT, DEV_SYNC]
        assert world.dev.logins[-1] == "SECRET-old-eso-dev" and world.dev.syncs == 1

    def test_a_restart_that_does_not_come_up_is_rolled_back(self, tmp_path):
        world = DevWorld(tmp_path)
        world.dev.stuck.add("external-secrets-prd/external-secrets-prd")
        executor = world.executor(ESO_DEV)
        assert executor.run() is Outcome.FAILED
        assert world.failure() == (
            DEV_ROLLOUT,
            f"{ESO_DEPLOYMENT} not Ready within 15 min: 0/1 Ready",
        )
        world.dev.stuck.clear()
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.as_before() and world.reruns() == [DEV_ROLLOUT]
        assert world.dev.logins[-1] == "SECRET-old-eso-dev"

    def test_a_webhook_that_never_answers_fails_the_sync_which_did_not_land(self, tmp_path):
        world = DevWorld(tmp_path, webhook=10_000)
        executor = world.executor(ESO_DEV)
        assert executor.run() is Outcome.FAILED
        assert world.failure() == (
            DEV_SYNC,
            f"dev took no write of ExternalSecret ceph-csi-rbd-prd/csi-rbd-secret within 15 min: "
            f"PATCH {DEV_ES_PATH}?dryRun=All: HTTP 500: no",
        )
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.as_before() and world.reruns() == [DEV_ROLLOUT]

    def test_a_write_dev_refuses_is_not_waited_for(self, tmp_path):
        world = DevWorld(tmp_path, running=True)
        world.dev.refused = {("PATCH", DEV_ES_PATH): 403}
        assert world.run(ESO_DEV) is Outcome.FAILED
        assert world.failure() == (DEV_SYNC, f"PATCH {DEV_ES_PATH}?dryRun=All: HTTP 403: no")
        assert world.dev.now < 60

    def test_dev_gone_after_the_mint_the_new_secret_id_is_destroyed_without_it(self, tmp_path):
        world = DevWorld(tmp_path)
        login = world.bao.logged_in

        def power_off(token):
            world.bao.logged_in = login
            world.boots = False
            world.vm.status = "stopped"
            world.halt()
            return login(token)

        world.bao.logged_in = power_off
        executor = world.executor(ESO_DEV)
        assert executor.run() is Outcome.FAILED
        assert world.failure()[0] == DEV_SECRET
        assert len(world.live("eso-dev")) == 2
        assert executor.abort() is Outcome.ROLLED_BACK
        assert world.as_before()

    def test_dev_gone_after_its_secret_was_written_the_rollback_waits_for_it(self, tmp_path):
        world = DevWorld(tmp_path)
        del world.dev.objects["externalsecrets", *DEV_ES]
        executor = world.executor(ESO_DEV)
        assert executor.run() is Outcome.FAILED
        world.boots = False
        assert executor.abort() is Outcome.ROLLBACK_FAILED
        failed = world.recorder.failures()[-1]
        assert failed.step.id == DEV_SECRET
        assert failed.error.startswith(
            "srvk8sdev did not answer within 15 min: dev does not answer"
        )
        assert len(world.live("eso-dev")) == 2  # dev's Secret holds the new one
        world.boots = True
        assert executor.run() is Outcome.ROLLED_BACK
        assert world.as_before()

    def test_a_secret_dev_does_not_have_fails_it_before_anything_is_minted(self, tmp_path):
        world = DevWorld(tmp_path, running=True)
        del world.dev.objects["secrets", *ESO_SECRET]
        assert world.run(ESO_DEV) is Outcome.FAILED
        assert world.failure() == (
            "approle.mint",
            "Secret external-secrets-prd/openbao-eso-approle on dev does not exist",
        )
        assert world.live("eso-dev") == OLD_DEV

    def test_the_night_rotates_it_with_srvk8sdev_off_and_no_operator(self, tmp_path):
        world = DevWorld(tmp_path)
        for leaf in (ROTATOR, ESO, JENKINS, BACKUP, IAC_AGENT, ADMIN):
            put_state(world.bao, leaf, stamps={"secret_id": NOW.date().isoformat()})
        world.bao.new_version("rotator/youtrack", {"token": JEEVES})
        world.bao.new_version("rotator/telegram", {"token": BOT})
        telegram, ticks = FakeTelegram(), itertools.count()
        switches = Switches(
            dry_run=False,
            paused=False,
            kinds_enabled=frozenset({"approle"}),
            max_rotations_per_run=10,
            card_tag=TAG,
            telegram_chat_id=CHAT,
        )
        ended = nightly.run(
            client(world.bao),
            Cluster(world.cluster.kube()),
            world.kinds,
            switches,
            youtrack=lambda token: YouTrack(token, opener=FakeYouTrack()),
            telegram=lambda token, chat: Telegram(token, chat, opener=telegram),
            out=lambda line: None,
            holder="run on srviac, pid 7",
            now=lambda: NOW + timedelta(microseconds=next(ticks)),
            pve=world.pve,
        )
        assert ended == 0 and "Rotated 1:" in telegram.messages[-1]
        (new,) = world.live("eso-dev")
        assert world.dev.held() == new != "SECRET-old-eso-dev"
        assert world.pve_cluster.commands() == [("pve", "start"), ("pve", "shutdown")]


class Ctx:
    def __init__(self, bao, staged=None):
        self.bao = client(bao)
        self.now = NOW
        self.values = dict(staged or {})

    def stage(self, name, value):
        self.values[name] = value

    def staged(self, name):
        return self.values.get(name)


class TestTheSteps:
    def bao(self):
        return bao_of(seed_store())

    def test_a_mint_resumed_after_its_secret_id_was_staged_mints_no_other(self):
        bao = self.bao()
        mint = Mint("jenkins", "secret_id", SECRET, 90, "Jenkins", None)
        ctx = Ctx(bao)
        mint.run(ctx)
        del ctx.values[NEW]
        assert mint.run(ctx) == f"expires {IN_90_DAYS}"
        assert bao.minted == 1 and ctx.staged(NEW) == "accessor-jenkins-new-1"
        assert ctx.staged(expiry_name("secret_id")) == IN_90_DAYS

    def test_a_mint_retried_keeps_the_accessor_it_staged_as_the_consumer_s(self):
        bao = self.bao()
        # A first attempt staged the old accessor, minted, and lost the answer.
        bao.approles["jenkins"]["secret_ids"]["SECRET-lost"] = {"accessor": "lost", "ttl": 7776000}
        ctx = Ctx(bao, {OLD: "accessor-old-jenkins"})
        Mint("jenkins", "secret_id", SECRET, 90, "Jenkins", None).run(ctx)
        assert ctx.staged(OLD) == "accessor-old-jenkins"

    def test_a_consumer_holding_a_secret_id_that_is_not_live_leaves_nothing_to_destroy(self):
        bao = self.bao()
        ctx = Ctx(bao)
        Mint("eso", "secret_id", SECRET, 90, "Secret", lambda ctx: "SECRET-long-gone").run(ctx)
        assert ctx.staged(OLD) == ""
        assert DestroyOldAccessor("eso", "Secret").run(ctx) == (
            "nothing to destroy: it held no live secret_id"
        )
        assert set(bao.live("eso")) == {"SECRET-old-eso", "SECRET-stray-eso", ctx.staged(SECRET)}

    def test_a_destroy_run_again_finds_the_accessor_gone(self):
        bao = self.bao()
        ctx = Ctx(bao, {OLD: "accessor-old-jenkins"})
        destroy = DestroyOldAccessor("jenkins", "Jenkins")
        assert destroy.run(ctx) == "accessor accessor-old-jenkins destroyed"
        assert destroy.run(ctx) == "accessor accessor-old-jenkins is gone already"
        assert destroy.undo is None and destroy.mutates

    def test_a_role_openbao_does_not_have_fails_the_mint(self):
        bao = self.bao()
        del bao.approles["jenkins"]
        with pytest.raises(StepFailed, match="OpenBao has no AppRole jenkins"):
            Mint("jenkins", "secret_id", SECRET, 90, "Jenkins", None).run(Ctx(bao))

    def test_the_kv_delivery_stages_the_secret_id_for_its_kv_write(self, tmp_path):
        plan = World(tmp_path).plan(ROTATOR)
        assert plan.steps[0].secret == value_name("secret_id")
