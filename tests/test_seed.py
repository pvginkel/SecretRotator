"""The packaged seed over the packaged key-name inventory: every leaf the store holds after the
go-live expands to one compliant entry per key, and the seed says what AnsibleSpecs
secret-rotation/catalog.md says.

store-keys.json maps each leaf to its data key names (no values): the value-blind inventory of
2026-10-04 after slice 044's cutover, plus the rotator's own leaves and markers (catalog
§ rotator/), jenkins/grafana-api, which the store holds once the operator stores Jenkins'
Grafana token (slice 046), the two Notifications leaves, which the operator seeds at the
platform's go-live (slice 065), the Jenkins adapter's leaf, which the operator seeds at its
go-live (slice 066), and rotator/operator-password, which the operator enters before its first
renewal. A leaf added to the seed is added there with its key names. On 2026-12-31 the
live mount held these beyond it: `authorization` of jenkins-mcp's leaf, which its `user` and `token`
replace before the go-live, and what leaves OpenBao, being no secret or read by nothing: the leaves
eso/prd/prometheus/prd/healthchecks and jenkins/iot-mqtt, six keys with Telegram chat ids, and the
Terraform states' age public key with its two copies in the KubeCoder catalogs."""

import datetime
import json
import re
import tempfile
from pathlib import Path

import pytest
from fake_cluster import application as argo_application
from fake_cluster import externalsecret, pod_spec, snapshot, workload

from secret_rotator import annotate as ann
from secret_rotator import audit as aud
from secret_rotator import cli, registry
from secret_rotator.cluster import Cluster
from secret_rotator.contract import MAX_VALUE_BYTES, NONE, copy_target, dump_entry, is_scheduled
from secret_rotator.kinds.manual import TYPES
from secret_rotator.kinds.terraform.steps import Keeper, keeper_file
from secret_rotator.plan import make

APPROLES = ("backup", "eso", "eso-dev", "iac-agent", "jenkins", "openbao-admin")
BOOTSTRAP = (
    "age-private-key",
    "ansible-vault-passphrase",
    "git-api-token",
    "jenkins-agent-secret",
    "jwk-provisioner-password",
    "seal-key",
)
CATALOG = "eso/prd/kubecoder/prd/catalog"
NTFY_AUTH = "eso/prd/notifications/prd/ntfy-auth"
REGISTRATIONS = "eso/prd/notifications/prd/registrations"
# rotator/terraform/<app>/<keeper>: its data key, its deploy repo and the app's directory in it
# ("" for its root), the Secret Terraform writes in the Application's namespace, and the
# Deployments that read it on prd. A Secret only CronJobs read has none, nor has a database's
# read-only role's, whose password people's tools take from its copy in the KubeCoder prd catalog,
# nor one that no promotion has brought to production yet.
TERRAFORM = {
    "3dhouse-prd/db": ("password", "3DHouseDeploy", "", "3dhouse-db", ("3dhouse",)),
    "3dhouse-prd/keycloak_client": (
        "client_secret",
        "3DHouseDeploy",
        "",
        "keycloak-client",
        ("3dhouse",),
    ),
    "3dhouse-prd/readonly": ("password", "3DHouseDeploy", "", "3dhouse-db-readonly", ()),
    "3dhouse-prd/s3": ("access_key", "3DHouseDeploy", "", "s3-credentials", ("3dhouse",)),
    "dnsmasq-prd/keycloak_client": (
        "client_secret",
        "DnsmasqDeploy",
        "",
        "keycloak-client",
        ("dhcp-app",),
    ),
    "electronics-inventory-prd/db": (
        "password",
        "ElectronicsInventoryDeploy",
        "",
        "electronics-inventory-db",
        ("electronics-inventory",),
    ),
    "electronics-inventory-prd/keycloak_client": (
        "client_secret",
        "ElectronicsInventoryDeploy",
        "",
        "keycloak-client",
        ("electronics-inventory",),
    ),
    "electronics-inventory-prd/s3": (
        "access_key",
        "ElectronicsInventoryDeploy",
        "",
        "s3-credentials",
        ("electronics-inventory",),
    ),
    "fieldnotes-prd/keycloak_client": (
        "client_secret",
        "FieldnotesDeploy",
        "",
        "keycloak-client",
        ("fieldnotes",),
    ),
    "filexfer-prd/keycloak_client": (
        "client_secret",
        "HomelabAppsDeploy",
        "filexfer",
        "keycloak-client",
        ("filebrowser",),
    ),
    "grafana-prd/keycloak_client": (
        "client_secret",
        "PlatformAddOnsDeploy",
        "grafana",
        "keycloak-client",
        ("grafana",),
    ),
    "guacamole-prd/db": (
        "password",
        "HomelabAppsDeploy",
        "guacamole",
        "guacamole-db",
        ("guacamole",),
    ),
    "iot-prd/db": ("password", "IotDeploy", "", "iotsupport-db", ("iotsupport",)),
    "iot-prd/keycloak_client": (
        "client_secret",
        "IotDeploy",
        "",
        "keycloak-client",
        ("iotsupport",),
    ),
    "iot-prd/keycloak_client_admin": (
        "client_secret",
        "IotDeploy",
        "",
        "keycloak-client-admin",
        ("iotsupport",),
    ),
    "iot-prd/readonly": ("password", "IotDeploy", "", "iotsupport-db-readonly", ()),
    "iot-prd/s3": ("access_key", "IotDeploy", "", "s3-credentials", ("iotsupport",)),
    "keycloak-dev/db": ("password", "HomelabAppsDeploy", "keycloak", "keycloak-db", ("keycloak",)),
    "keycloak-prd/db": ("password", "HomelabAppsDeploy", "keycloak", "keycloak-db", ("keycloak",)),
    "kubecoder-prd/claude_home": ("token", "KubeCoderDeploy", "", "claude-home-backup-upload", ()),
    "pgadmin-prd/keycloak_client": (
        "client_secret",
        "HomelabAppsDeploy",
        "pgadmin",
        "keycloak-client",
        ("pgadmin",),
    ),
    "pilot-dev/core_db": ("password", "PilotDeploy", "", "pilot-core-db", ("pilot-core",)),
    "pilot-dev/db": ("password", "PilotDeploy", "", "pilot-db", ("pilot",)),
    "pilot-dev/keycloak_client": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client",
        ("pilot", "pilot-core"),
    ),
    "pilot-dev/keycloak_client_projects": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client-projects",
        ("pilot", "pilot-core"),
    ),
    "pilot-dev/keycloak_client_service": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client-service",
        ("pilot", "pilot-tools"),
    ),
    "pilot-prd/core_db": ("password", "PilotDeploy", "", "pilot-core-db", ()),
    "pilot-prd/db": ("password", "PilotDeploy", "", "pilot-db", ("pilot",)),
    "pilot-prd/keycloak_client": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client",
        ("pilot",),
    ),
    "pilot-prd/keycloak_client_projects": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client-projects",
        (),
    ),
    "pilot-prd/keycloak_client_service": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client-service",
        ("pilot",),
    ),
    "pilot-prd/keycloak_client_status_matrix": (
        "client_secret",
        "PilotDeploy",
        "",
        "keycloak-client-status-matrix",
        ("pilot-status-matrix",),
    ),
    "pilot-prd/readonly": ("password", "PilotDeploy", "", "pilot-db-readonly", ()),
    "postgres-pas-prd/backups": (
        "token",
        "HomelabAppsDeploy",
        "postgres-pas",
        "postgres-backup-upload",
        (),
    ),
    "recipe-import-prd/keycloak_client": (
        "client_secret",
        "RecipeImportDeploy",
        "",
        "keycloak-client",
        ("recipe-import",),
    ),
    "storage-prd/backup_reader": (
        "access_key",
        "HomelabAppsDeploy",
        "storage",
        "backup-reader-credentials",
        (),
    ),
    "youtrack-prd/backups": (
        "token",
        "HomelabAppsDeploy",
        "youtrack",
        "youtrack-backup-upload",
        (),
    ),
    "zigbee2mqtt-prd/keycloak_client": (
        "client_secret",
        "Zigbee2mqttDeploy",
        "",
        "keycloak-client",
        ("zigbee-control",),
    ),
}
# The keys whose rotation would restart production's Pilot, or pilot-dev, markers apart.
ON_HOLD = {
    ("eso/prd/pilot/projects-token", "token", "random"),
    ("eso/prd/pilot/prd/kubecoder", "token", "kubecoder-client"),
    ("eso/prd/pilot/prd/sync", "token", "random"),
    ("eso/prd/pilot/prd/vapid", "private_key", "external"),
    ("eso/prd/youtrack/prd/webhook-token", "token", "random"),
    (CATALOG, "pilot-prd-db-readonly-password", "external"),
    ("eso/prd/pilot/dev/kubecoder", "token", "external"),
    ("eso/prd/pilot/dev/sync", "token", "random"),
}
# What a note says of until when its marker waits: for production's Pilot, for a time at which
# pilot-dev is quiet, and for the kind to write a read-only role's copy in the catalog too.
PRODUCTION_HELD = (
    "until PilotDeploy's main has no heldDown: true in config/prd/values.yaml any more"
)
DEV_IN_USE = "Until a time is set at which pilot-dev is quiet"
COPY_UNWRITTEN = "until the kind also writes the copy"
# The markers at never, each with what its note says.
HELD = {
    "3dhouse-prd/readonly": (COPY_UNWRITTEN,),
    "iot-prd/readonly": (COPY_UNWRITTEN,),
    "pilot-dev/core_db": (DEV_IN_USE,),
    "pilot-dev/db": (DEV_IN_USE,),
    "pilot-dev/keycloak_client": (DEV_IN_USE,),
    "pilot-dev/keycloak_client_projects": (DEV_IN_USE,),
    "pilot-dev/keycloak_client_service": (DEV_IN_USE,),
    "pilot-prd/core_db": (PRODUCTION_HELD, "The promotion that ends the hold brings both"),
    "pilot-prd/db": (PRODUCTION_HELD,),
    "pilot-prd/keycloak_client": (PRODUCTION_HELD,),
    "pilot-prd/keycloak_client_projects": (
        PRODUCTION_HELD,
        "The promotion that ends the hold brings both",
    ),
    "pilot-prd/keycloak_client_service": (PRODUCTION_HELD,),
    "pilot-prd/keycloak_client_status_matrix": (PRODUCTION_HELD,),
    "pilot-prd/readonly": (PRODUCTION_HELD, COPY_UNWRITTEN),
}
# The markers' Applications that follow prd, the branch a promotion moves; the others follow main.
PROMOTED = {"kubecoder-prd", "pilot-prd"}
# The markers' Applications the releases chart renders multi-source: upstream apps (ArgoCDDeploy
# releases/values.yaml, an entry with `upstream:`).
UPSTREAM = {"grafana-prd"}
# The Deployments of the markers' namespaces as a snapshot of prd held them on 2026-10-10,
# pgadmin-prd's, dnsmasq-prd's, electronics-inventory-prd's, fieldnotes-prd's, zigbee2mqtt-prd's
# and iot-prd's on 2026-11-21, grafana-prd's on 2026-11-23, filexfer-prd's on 2026-12-21,
# 3dhouse-prd's and recipe-import-prd's on 2026-12-31 and kubecoder-prd's, pilot-dev's and
# pilot-prd's on 2027-01-01, with the Secrets each reads; the CronJobs s3-mirror, youtrack-backup,
# postgres-backup and claude-home-backup read four other markers' Secrets, and nothing on prd reads
# the three read-only roles'.
PRD = {
    ("3dhouse-prd", "3dhouse"): (
        "3dhouse-db",
        "3dhouse-secret-key",
        "keycloak-client",
        "s3-credentials",
    ),
    ("dnsmasq-prd", "dhcp"): (),
    ("dnsmasq-prd", "dhcp-app"): ("dnsmasq-dhcp-app", "keycloak-client"),
    ("dnsmasq-prd", "dnsmasq-management-api"): ("management-api-auth",),
    ("electronics-inventory-prd", "electronics-inventory"): (
        "electronics-inventory-app",
        "electronics-inventory-db",
        "electronics-inventory-drain-auth",
        "electronics-inventory-mouser",
        "electronics-inventory-openai",
        "keycloak-client",
        "s3-credentials",
    ),
    ("fieldnotes-prd", "fieldnotes"): (
        "fieldnotes-app-secret-key",
        "fieldnotes-client-token-mcp",
        "fieldnotes-client-token-skills",
        "fieldnotes-drain-auth",
        "fieldnotes-github-webhook-secret",
        "fieldnotes-kubecoder-controller",
        "fieldnotes-mcp-token",
        "fieldnotes-store-token",
        "fieldnotes-youtrack-token",
        "fieldnotes-youtrack-webhook-token",
        "keycloak-client",
    ),
    ("filexfer-prd", "filebrowser"): ("keycloak-client",),
    ("filexfer-prd", "samba"): ("filexfer-passwords",),
    ("grafana-prd", "grafana"): ("grafana-admin", "keycloak-client"),
    ("guacamole-prd", "guacamole"): ("guacamole-db",),
    ("iot-prd", "iotsupport"): (
        "iot-app",
        "iot-architecture-pipeline",
        "iot-elastic-credentials",
        "iot-mqtt",
        "iot-wifi",
        "iotsupport-db",
        "keycloak-client",
        "keycloak-client-admin",
        "s3-credentials",
    ),
    ("keycloak-dev", "keycloak"): ("keycloak-db",),
    ("keycloak-prd", "keycloak"): ("keycloak-db",),
    ("kubecoder-prd", "kubecoder-bot"): ("kubecoder-bot-token", "kubecoder-client-token-bot"),
    ("kubecoder-prd", "kubecoder-controller"): (
        "kubecoder-client-token-bot",
        "kubecoder-client-token-mcp",
        "kubecoder-github-token",
        "kubecoder-step-ca-provisioner-password",
    ),
    ("kubecoder-prd", "kubecoder-mcp"): ("kubecoder-client-token-mcp", "kubecoder-mcp-auth-token"),
    ("pgadmin-prd", "pgadmin"): ("keycloak-client", "postgres-pgadmin-admin"),
    ("pilot-dev", "pilot"): (
        "keycloak-client",
        "keycloak-client-projects",
        "keycloak-client-service",
        "pilot-collector-token",
        "pilot-db",
        "pilot-drain-auth",
        "pilot-extensions-key",
        "pilot-kubecoder",
        "pilot-projects-token",
        "pilot-secret-key",
        "pilot-sync",
        "pilot-vapid",
    ),
    ("pilot-dev", "pilot-collector"): ("pilot-collector-token",),
    ("pilot-dev", "pilot-core"): (
        "keycloak-client",
        "keycloak-client-projects",
        "pilot-core-db",
        "pilot-core-drain-auth",
        "pilot-core-secret-key",
    ),
    ("pilot-dev", "pilot-tools"): ("keycloak-client-service", "pilot-projects-token"),
    ("pilot-prd", "pilot"): (
        "keycloak-client",
        "keycloak-client-service",
        "pilot-collector-token",
        "pilot-db",
        "pilot-drain-auth",
        "pilot-extensions-key",
        "pilot-kubecoder",
        "pilot-projects-token",
        "pilot-secret-key",
        "pilot-sync",
        "pilot-vapid",
        "pilot-youtrack-webhook-token",
    ),
    ("pilot-prd", "pilot-collector"): ("pilot-collector-token",),
    ("pilot-prd", "pilot-status-matrix"): (
        "keycloak-client-status-matrix",
        "pilot-status-matrix-mqtt",
    ),
    ("postgres-pas-prd", "postgres-pooler-rw"): (),
    ("recipe-import-prd", "recipe-import"): (
        "keycloak-client",
        "recipe-import-openai",
        "recipe-import-secret-key",
        "recipe-import-trello",
    ),
    ("storage-prd", "backup-server"): (),
    ("storage-prd", "storage"): (),
    ("youtrack-prd", "youtrack"): (),
    ("zigbee2mqtt-prd", "code-server"): (),
    ("zigbee2mqtt-prd", "zigbee-control"): ("keycloak-client", "zigbee2mqtt-app"),
    ("zigbee2mqtt-prd", "zigbee2mqtt1"): (),
    ("zigbee2mqtt-prd", "zigbee2mqtt2"): (),
}


# The names of the keys that hold a user name or a client id, which OpenBao keeps beside their
# secret. The id the rotator logs in to OpenBao with is a client id under AppRole's name for one.
KEPT = re.compile(r"(.+[-_])?(user|username|client[-_]id)")
ROTATOR_ID = ("iac/rotator-approle", "role_id")


def misplaced(entries) -> list[str]:
    """Each key of kind none that is neither a user name nor a client id, and each copy of one."""
    lines = []
    for leaf, by_key in entries.items():
        for key, fields in by_key.items():
            source = copy_target(fields["kind"])
            holder, name = source or (leaf, key)
            if entries[holder][name]["kind"] != NONE:
                continue
            if KEPT.fullmatch(name) or (holder, name) == ROTATOR_ID:
                continue
            what = f"is a copy of {holder}#{name}, which is" if source else "is"
            lines.append(
                f"{leaf}#{key} {what} of kind none and neither a user name nor a client id. A "
                "secret takes the kind that renews it. Any other value belongs in the settings of "
                "what reads it, not in OpenBao: config/<stage>/values.yaml of its deploy "
                "repository, which has to be private for a chat id or a private URL."
            )
    return lines


def audit_offline(keys_file: Path) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = cli.main(["audit", "--keys", str(keys_file)], out=lines.append, environ={})
    return code, lines


@pytest.fixture(scope="module")
def seed():
    return ann.load_seed(ann.DEFAULT_SEED)


@pytest.fixture
def store():
    return json.loads(ann.DEFAULT_KEYS.read_text())


@pytest.fixture(scope="module")
def entries(seed):
    """Each leaf's entries as annotate expands them over the inventory's keys."""
    keys = json.loads(ann.DEFAULT_KEYS.read_text())
    return {leaf: ann.expand(seed.leaves[leaf], keys[leaf]) for leaf in seed.leaves}


def test_every_key_of_every_leaf_has_its_compliant_entry(store):
    code, lines = audit_offline(Path(str(ann.DEFAULT_KEYS)))
    assert lines[-1].startswith(
        f"0 finding(s) on 0 of {len(store)} leaf(s); blocked: 0 leaf(s), 0 key(s);"
    ), lines
    assert code == 0


def test_the_seed_covers_exactly_the_stores_leaves_and_keys(seed, store, entries):
    assert sorted(seed.leaves) == sorted(store)
    assert {leaf: sorted(e) for leaf, e in entries.items()} == {
        leaf: sorted(keys) for leaf, keys in store.items()
    }
    for leaf, held in seed.leaves.items():
        assert set(held.keys) <= set(store[leaf]), leaf


def test_no_key_is_none_but_a_user_name_or_a_client_id(entries):
    refused = misplaced(entries)
    assert not refused, "\n".join(refused)


@pytest.mark.parametrize(
    "key",
    [
        "chat-ids",
        "chat_id",
        "kerstdiner-telegram-chat-ids",
        "ping_url",
        "age_public_key",
        "role_id",
        "username_url",
        "client_id_issuer",
        "superuser",
    ],
)
def test_any_other_key_of_kind_none_is_refused_and_so_is_its_copy(key):
    leaf, bag = "eso/prd/app/prd/config", "eso/prd/kubecoder/prd/catalog"
    lines = misplaced(
        {
            leaf: {key: {"kind": "none"}, "token": {"kind": "random"}},
            bag: {"app-username": {"kind": f"copy:{leaf}#{key}"}},
        }
    )
    assert [line.split(" and neither")[0] for line in lines] == [
        f"{leaf}#{key} is of kind none",
        f"{bag}#app-username is a copy of {leaf}#{key}, which is of kind none",
    ]
    assert all("config/<stage>/values.yaml of its deploy repository" in line for line in lines)


@pytest.mark.parametrize(
    ("leaf", "key"),
    [
        ("eso/prd/app/prd/config", "user"),
        ("eso/prd/app/prd/config", "admin-user"),
        ("eso/prd/app/prd/config", "username"),
        ("eso/prd/app/prd/config", "mosquitto-username"),
        ("eso/prd/app/prd/config", "client_id"),
        ("eso/prd/app/prd/config", "iotsupport-agent-client-id"),
        ROTATOR_ID,
    ],
)
def test_a_user_name_and_a_client_id_may_be_none_and_be_copied_under_any_name(leaf, key):
    copy = {"copied": {"kind": f"copy:{leaf}#{key}"}}
    assert misplaced({leaf: {key: {"kind": "none"}}, "eso/prd/other/prd/config": copy}) == []


def test_the_keys_that_take_a_default_a_key_added_to_their_leaf_would_take_too(seed, store):
    # A key that joins this list needs an entry of its own under its leaf's `keys:`.
    assert {
        leaf: keys
        for leaf in seed.leaves
        if (keys := ann.defaulted(seed.leaves[leaf], store[leaf]))
    } == {
        REGISTRATIONS: [
            "alertmanager-token",
            "jenkins-token",
            "kerstdiner-token",
            "kubecoder-dev-token",
            "kubecoder-token",
        ],
        "eso/prd/jenkins-mcp/prd/config": ["bearer-token"],
        "eso/prd/trello-mcp/prd/trello": ["bearer-token"],
    }


def test_every_entry_fits_the_metadata_s_512_bytes(entries):
    for leaf, by_key in entries.items():
        for key, fields in by_key.items():
            assert len(dump_entry(fields).encode()) <= MAX_VALUE_BYTES, (leaf, key)


def test_it_holds_until_jenkins_grafana_token_is_stored(store):
    # The operator creates the token in Grafana and stores it (slice 046 Ruling D1).
    del store["jenkins/grafana-api"]
    with tempfile.TemporaryDirectory() as tmp:
        keys = Path(tmp, "keys.json")
        keys.write_text(json.dumps(store))
        code, lines = audit_offline(keys)
    assert lines[0] == "seed leaf not in the key file: jenkins/grafana-api"
    assert lines[-1].startswith(f"0 finding(s) on 0 of {len(store)} leaf(s)")
    assert code == 0


def test_the_per_key_cadences_of_ruling_q1(entries):
    want = {
        "eso/prd/trello-mcp/prd/trello": {
            "api-key": ("manual", "365d"),
            "bearer-token": ("random", "14d"),
            "token": ("manual", "365d"),
        },
        "iac/tf-backend": {
            "age_secret_key": ("external", "365d"),
            "github_token": ("manual", "365d"),
        },
        "shared/samba/users": {
            "mvdbovenkamp": ("manual", "never"),
            "pvginkel": ("samba-user", "365d"),
        },
    }
    for leaf, keys in want.items():
        got = {key: (f["kind"], f.get("interval")) for key, f in entries[leaf].items()}
        assert got == keys, leaf
    trello = entries["eso/prd/trello-mcp/prd/trello"]
    for key in ("api-key", "token"):
        assert trello[key]["notes"].endswith("How it really rotates is ANS-285's."), key


def test_every_never_manual_and_external_key_carries_its_own_notes(entries):
    for leaf, by_key in entries.items():
        for key, fields in by_key.items():
            if fields.get("interval") == "never" or fields["kind"] in ("manual", "external"):
                assert fields.get("notes", "").strip(), (leaf, key)


def test_a_note_the_catalog_gives_one_key_of_a_leaf_is_that_key_s_alone(entries):
    noted = {
        CATALOG: {
            "3dhouse-prd-db-readonly-password",
            "ansible-vault-password",
            "argocd-token",
            "grafana-api-key",
            "iotsupport-agent-client-secret",
            "iotsupport-prd-db-readonly-password",
            "mosquitto-password",
            "openai-api-key",
            "pilot-dev-test-password",
            "pilot-prd-db-readonly-password",
            "ssh-key-homeassistant",
            "ssh-key-pve",
        },
        "iac/tf-backend": {"age_secret_key", "github_token"},
        "eso/prd/jenkins-mcp/prd/config": {"token"},
        "eso/prd/recipe-import/prd/trello": {"api_key", "token"},
        "eso/prd/trello-mcp/prd/trello": {"api-key", "token"},
        "shared/samba/users": {"mvdbovenkamp"},
        "eso/prd/newsfilter/prd/telegram": {"bot-token"},
        "eso/prd/telegram-mcp/prd/telegram": {"bot-token"},
        "eso/prd/prometheus/prd/telegram": {"bot_token"},
        NTFY_AUTH: {
            "pvginkel-password",
            "pvginkel-hash",
            "mvdbovenkamp-password",
            "mvdbovenkamp-hash",
            "bridge-hash",
            "bridge-token",
        },
        REGISTRATIONS: {
            "kerstdiner-telegram-bot-token",
            "pilot-app-pvginkel-token",
            "pilot-app-mvdbovenkamp-token",
            "pilot-app-dev-pvginkel-token",
        },
    }
    for leaf, keys in noted.items():
        assert {k for k, f in entries[leaf].items() if "notes" in f} == keys, leaf
    assert entries[CATALOG]["ansible-vault-password"]["notes"].startswith("The bootstrap tier")
    assert entries["eso/prd/calendar-support/prd/google-service-account"]["key_json"]["notes"] == (
        "GCP project calendar-display-437018."
    )


def test_the_elastic_leaves_carry_no_note(entries):
    # R4: the sweep's notes on them are not the seed's.
    for leaf in ("eso/prd/filebeat/prd/elastic-credentials", "eso/prd/iot/prd/elastic-credentials"):
        assert not any("notes" in f for f in entries[leaf].values()), leaf


def test_the_bags_vault_passphrase_is_the_bootstrap_tier_external_and_activates_nothing(
    seed, entries
):
    assert entries[CATALOG]["ansible-vault-password"] | {"notes": ""} == {
        "kind": "external",
        "interval": "365d",
        "activate": "none",
        "notes": "",
    }
    store = ann.offline_store(Path(str(ann.DEFAULT_KEYS)), seed, print)
    result = aud.audit(store)
    assert result.findings == []
    due = [s for s in aud.due_keys(store, result, datetime.date(2026, 10, 6)) if s.leaf == CATALOG]
    assert {s.key for s in due if s.kind == "external"} == {
        "3dhouse-prd-db-readonly-password",
        "ansible-vault-password",
        "iotsupport-agent-client-secret",
        "iotsupport-prd-db-readonly-password",
        "pilot-dev-test-password",
    }
    assert {s.key for s in due if s.kind == "manual"} == {
        "argocd-token",
        "grafana-api-key",
        "openai-api-key",
        "ssh-key-homeassistant",
        "ssh-key-pve",
    }


def test_the_keys_rotated_outside_the_tool_are_external_at_365_days(entries):
    # design R82, R161; and the keys of 2026-12-31, each renewed where it is made: in Keycloak, in
    # KubeCoder's controller on dev, or by a Terraform whose Secret the catalog holds a copy of.
    held = {(leaf, key) for leaf, key, kind in ON_HOLD if kind == "external"}
    want = held | {
        (CATALOG, "3dhouse-prd-db-readonly-password"),
        (CATALOG, "iotsupport-agent-client-secret"),
        (CATALOG, "iotsupport-prd-db-readonly-password"),
        (CATALOG, "pilot-dev-test-password"),
        *((f"rotator/bootstrap/{b}", b) for b in BOOTSTRAP),
        (CATALOG, "ansible-vault-password"),
        ("eso/prd/homeapps/extension-signing", "private-key"),
        ("eso/prd/pilot/dev/vapid", "private_key"),
        ("shared/wifi-iot", "password"),
        ("iac/tf-backend", "age_secret_key"),
        ("eso/prd/storage/prd/s3-mirror", "password"),
        ("eso/prd/storage/prd/s3-mirror", "salt"),
        (NTFY_AUTH, "pvginkel-hash"),
        (NTFY_AUTH, "mvdbovenkamp-hash"),
        (NTFY_AUTH, "bridge-hash"),
    }
    external = {
        (leaf, key): fields
        for leaf, by_key in entries.items()
        for key, fields in by_key.items()
        if fields["kind"] == "external"
    }
    assert set(external) == want
    for at, fields in external.items():
        interval = "never" if at in held else "365d"
        assert (fields["interval"], fields["activate"], "args" in fields) == (
            interval,
            "none",
            False,
        ), at
        assert fields["notes"].strip(), at
    markers = [external[f"rotator/bootstrap/{b}", b]["notes"] for b in BOOTSTRAP]
    assert len(set(markers)) == len(BOOTSTRAP)
    assert all(n.startswith("The bootstrap tier: ") for n in markers)
    wifi = external["shared/wifi-iot", "password"]["notes"]
    assert "beside the old" in wifi and "remove the old from the router" in wifi


def test_the_never_keys_that_stay_until_their_cards_land(entries):
    # design R84; and what restarts Pilot (test_what_restarts_pilot_is_on_hold), and the markers
    # that are on hold or whose copy the kind doesn't write.
    never = {
        (leaf, key, fields["kind"])
        for leaf, by_key in entries.items()
        for key, fields in by_key.items()
        if fields.get("interval") == "never"
    }
    assert never == {
        ("jenkins/intercom-android-keystore", "password", "manual"),
        ("jenkins/mydownloads-android-keystore", "password", "manual"),
        ("jenkins/recipe-import-android-keystore", "password", "manual"),
        ("jenkins/scantopdf-android-keystore", "password", "manual"),
        ("shared/samba/users", "mvdbovenkamp", "manual"),
        ("shared/jenkins/admin-password", "password", "manual"),
        *ON_HOLD,
        *((f"rotator/terraform/{at}", TERRAFORM[at][0], "terraform") for at in HELD),
    }


def test_what_restarts_pilot_is_on_hold(entries):
    """A rotation that restarts production's Pilot, or renews its read-only role's password, waits
    until PilotDeploy's main no longer holds it down; one that restarts pilot-dev, until pilot-dev
    has a quiet time."""
    for leaf, key, kind in ON_HOLD:
        fields = entries[leaf][key]
        assert (fields["kind"], fields["interval"]) == (kind, "never"), (leaf, key)
        assert fields["notes"].startswith("On hold: "), (leaf, key)
        assert (PRODUCTION_HELD in fields["notes"]) == ("/pilot/dev/" not in leaf), (leaf, key)


def test_the_leaves_once_manual_carry_the_kind_the_catalog_gives(entries):
    want = {
        "eso/prd/argocd/prd/webhook": "random",
        "eso/prd/fieldnotes/prd/kubecoder-controller": "kubecoder-client",
        "eso/prd/grafana/prd/admin": "grafana-admin",
        "eso/prd/iot/prd/architecture-pipeline": "jenkins-job-token",
        "eso/prd/kubecoder/prd/step-ca-provisioner-password": "step-ca-password",
        "iac/ansible-ssh-key": "ssh-key",
        "iac/proxmox": "pve-root-password",
        "shared/dev/ceph-csi": "cephx",
        "shared/dev/ceph-rgw/s3": "rgw-admin",
        "shared/prd/ceph-csi": "cephx",
        "shared/prd/ceph-rgw/s3": "rgw-admin",
        "shared/samba/users": "samba-user",
    }
    for leaf, kind in want.items():
        assert kind in {f["kind"] for f in entries[leaf].values()}, leaf
    for key in ("kubeconfig", "kubeconfig-dev-write", "kubeconfig-prd-write"):
        assert entries[CATALOG][key]["kind"] == "k8s-sa-token"


def test_every_scheduled_manual_key_names_the_type_the_catalog_gives_it(entries):
    want = {
        ("eso/prd/argocd-hooks/git", "token"): "github-pat",
        ("eso/prd/argocd/prd/git", "token"): "github-pat",
        ("eso/prd/fieldnotes/prd/store-token", "token"): "github-pat",
        ("eso/prd/git-sync/prd/github", "token"): "github-pat",
        ("eso/prd/kubecoder/dev/github-token", "token"): "github-pat",
        ("eso/prd/kubecoder/prd/github-token", "token"): "github-pat",
        ("iac/tf-backend", "github_token"): "github-pat",
        ("jenkins/sops-publish", "token"): "github-pat",
        ("rotator/github", "token"): "github-pat",
        ("rotator/ssh-key/credentials", "token"): "github-pat",
        ("rotator/terraform/credentials", "token"): "github-pat",
        ("eso/prd/kubecoder/dev/bot-token", "token"): "telegram-bot-token",
        ("eso/prd/kubecoder/prd/bot-token", "token"): "telegram-bot-token",
        ("eso/prd/newsfilter/prd/telegram", "bot-token"): "telegram-bot-token",
        ("eso/prd/prometheus/prd/telegram", "bot_token"): "telegram-bot-token",
        ("eso/prd/telegram-mcp/prd/telegram", "bot-token"): "telegram-bot-token",
        (REGISTRATIONS, "kerstdiner-telegram-bot-token"): "telegram-bot-token",
        ("jenkins/kubecoder-test-bot", "token"): "telegram-bot-token",
        ("rotator/telegram", "token"): "telegram-bot-token",
        ("eso/prd/electronics-inventory/prd/openai", "api_key"): "openai-api-key",
        ("eso/prd/intercom/prd/openai", "api_key"): "openai-api-key",
        ("eso/prd/newsfilter/prd/openai", "api_key"): "openai-api-key",
        ("eso/prd/recipe-import/prd/openai", "api_key"): "openai-api-key",
        (CATALOG, "openai-api-key"): "openai-api-key",
        ("jenkins/openai-ci-cd", "api_key"): "openai-api-key",
        ("eso/prd/electronics-inventory/prd/mouser", "search_api_key"): "mouser-api-key",
        ("eso/prd/media/prd/mydownloads-tvdb", "tvdb-api-key"): "tvdb-api-key",
        ("eso/prd/media/prd/gluetun-wg", "config"): "torguard-wireguard",
        (CATALOG, "argocd-token"): "argocd-token",
        (CATALOG, "grafana-api-key"): "grafana-api-key",
        ("jenkins/grafana-api", "token"): "grafana-api-key",
        (CATALOG, "ssh-key-homeassistant"): "ssh-private-key",
        (CATALOG, "ssh-key-pve"): "ssh-private-key",
        ("eso/prd/recipe-import/prd/trello", "api_key"): "trello-api-credential",
        ("eso/prd/recipe-import/prd/trello", "token"): "trello-api-credential",
        ("eso/prd/trello-mcp/prd/trello", "api-key"): "trello-api-credential",
        ("eso/prd/trello-mcp/prd/trello", "token"): "trello-api-credential",
        ("eso/prd/sonos-controller/prd/plex", "token"): "plex-token",
        (NTFY_AUTH, "pvginkel-password"): "ntfy-password",
        (NTFY_AUTH, "mvdbovenkamp-password"): "ntfy-password",
        (NTFY_AUTH, "bridge-token"): "ntfy-access-token",
        (REGISTRATIONS, "pilot-app-pvginkel-token"): "notification-bridge-token",
        (REGISTRATIONS, "pilot-app-mvdbovenkamp-token"): "notification-bridge-token",
        (REGISTRATIONS, "pilot-app-dev-pvginkel-token"): "notification-bridge-token",
    }
    manual = {
        (leaf, key): fields
        for leaf, by_key in entries.items()
        for key, fields in by_key.items()
        if fields["kind"] == "manual"
    }
    scheduled = {at: f for at, f in manual.items() if f.get("interval") != "never"}
    assert {at: f.get("args", {}).get("type") for at, f in scheduled.items()} == want
    assert set(want.values()) == set(TYPES)
    assert [at for at, f in manual.items() if f.get("interval") == "never" and "args" in f] == []


def test_an_ntfy_password_and_its_hash_lead_to_the_runbook_s_block_for_one_user(entries):
    runbook = "Ansible docs/runbooks/notifications.md"
    block = f"{runbook}#rotating-one-users-password"
    notes = {key: fields["notes"] for key, fields in entries[NTFY_AUTH].items()}
    assert {key for key, text in notes.items() if block in text} == {
        "pvginkel-password",
        "pvginkel-hash",
        "mvdbovenkamp-password",
        "mvdbovenkamp-hash",
    }
    assert {key for key, text in notes.items() if f"{runbook}#seeding-both-leaves" in text} == {
        "bridge-hash",
        "bridge-token",
    }
    assert block in TYPES["ntfy-password"].instructions


def test_the_notifications_leaves_mint_their_tokens_and_hold_or_copy_the_bots_keys(entries):
    rollout = "k8s-rollout:notifications-prd/deployment/notifications"
    tokens = (
        "jenkins-token",
        "alertmanager-token",
        "kubecoder-token",
        "kubecoder-dev-token",
        "kerstdiner-token",
    )
    copies = {
        "kubecoder-telegram-bot-token": "eso/prd/kubecoder/prd/bot-token#token",
        "kubecoder-dev-telegram-bot-token": "eso/prd/kubecoder/dev/bot-token#token",
    }
    got = {
        key: (f["kind"], f.get("interval"), f.get("activate"))
        for key, f in entries[REGISTRATIONS].items()
    }
    assert got == {
        **{key: ("random", "14d", rollout) for key in tokens},
        **{key: (f"copy:{source}", None, rollout) for key, source in copies.items()},
        "kerstdiner-telegram-bot-token": ("manual", "365d", rollout),
        "pilot-app-pvginkel-token": ("manual", "365d", rollout),
        "pilot-app-mvdbovenkamp-token": ("manual", "365d", rollout),
        "pilot-app-dev-pvginkel-token": ("manual", "365d", rollout),
    }
    got = {
        key: (f["kind"], f.get("interval"), f.get("activate"))
        for key, f in entries[NTFY_AUTH].items()
    }
    assert got == {
        "pvginkel-password": ("manual", "365d", rollout),
        "mvdbovenkamp-password": ("manual", "365d", rollout),
        "bridge-token": ("manual", "365d", rollout),
        "pvginkel-hash": ("external", "365d", "none"),
        "mvdbovenkamp-hash": ("external", "365d", "none"),
        "bridge-hash": ("external", "365d", "none"),
    }


def test_the_jenkins_adapter_mints_its_jenkins_token_and_copies_its_registration_s(entries):
    got = {
        key: (f["kind"], f.get("interval"), f.get("activate"))
        for key, f in entries["eso/prd/jenkins-notifications-bridge/prd/config"].items()
    }
    assert got == {
        "jenkins-token": ("jenkins-token", "14d", "auto"),
        "notifications-token": (f"copy:{REGISTRATIONS}#jenkins-token", None, "auto"),
    }
    assert "eso/prd/jenkins-telegram-bot/prd/config" not in entries


def test_kerstdiner_s_leaf_copies_its_registration_s_token(entries):
    got = {
        key: (f["kind"], f.get("interval"), f.get("activate"))
        for key, f in entries["eso/prd/kerstdiner/prd/notifications"].items()
    }
    assert got == {"token": (f"copy:{REGISTRATIONS}#kerstdiner-token", None, "auto")}


def test_a_rotation_of_alertmanager_s_token_syncs_its_copy_and_leaves_alertmanager_running(
    seed, tmp_path
):
    """The adapter sidecar re-reads its token file on every call, so the copy's eso alone carries
    the token into the Alertmanager pod: the StatefulSet that mounts its Secret is not rolled."""
    leaf = "eso/prd/prometheus/prd/notifications"
    path = tmp_path / "snapshot.json"
    objects = [
        (
            "externalsecrets",
            externalsecret("notifications-prd", "registrations", extract=[REGISTRATIONS]),
        ),
        (
            "externalsecrets",
            externalsecret("prometheus-prd", "alertmanager-notifications", data=[(leaf, "token")]),
        ),
        (
            "deployments",
            workload(
                "Deployment",
                "notifications-prd",
                "notifications",
                pod_spec(env_from=["registrations"]),
                app="notifications-prd",
            ),
        ),
        (
            "statefulsets",
            workload(
                "StatefulSet",
                "prometheus-prd",
                "prometheus-prd-alertmanager",
                pod_spec(volume=["alertmanager-notifications"]),
                app="prometheus-prd",
            ),
        ),
    ]
    path.write_text(json.dumps(snapshot(objects)))
    cluster = Cluster.of_snapshot(path)
    kinds = registry.load()
    store = ann.offline_store(Path(str(ann.DEFAULT_KEYS)), seed, print)
    result = aud.audit(store, cluster, kinds)
    plan = make(kinds, REGISTRATIONS, "random", ["alertmanager-token"], result, cluster)
    assert [step.id for step in plan.steps] == [
        "random.generate:alertmanager-token",
        "kv.write",
        f"kv.copy:{leaf}#token",
        "eso.sync:notifications-prd/registrations",
        "eso.sync:prometheus-prd/alertmanager-notifications",
        "k8s.rollout:notifications-prd/deployment/notifications",
        "kv.stamp",
    ]
    assert not plan.needs_operator


def test_share_home_s_deploy_account_is_generated_and_the_prd_bag_copies_its_password(entries):
    got = {
        key: (f["kind"], f.get("args"), f.get("interval"), f.get("activate"))
        for key, f in entries["eso/prd/storage/prd/deploy-user"].items()
    }
    assert got == {
        "password": (
            "samba-user",
            {"account": "app"},
            "14d",
            "k8s-rollout:storage-prd/deployment/storage",
        ),
        "username": ("none", None, None, None),
    }
    assert (
        entries[CATALOG]["share-deployment-password"]["kind"]
        == "copy:eso/prd/storage/prd/deploy-user#password"
    )


def test_the_catalog_corrections(entries):
    assert (
        entries["eso/prd/argocd/prd/oidc"]["client_secret"]["activate"]
        == "k8s-rollout:argocd-prd/deployment/argocd-prd-server"
    )
    assert (
        entries["eso/prd/youtrack/prd/webhook-token"]["token"]["activate"]
        == "jenkins-job:YouTrack/YouTrackConfiguration?ROTATE_TOKEN=true"
    )
    for stage in ("prd", "dev"):
        bag = entries[f"eso/prd/kubecoder/{stage}/catalog"]
        activated = {
            f.get("activate") for f in bag.values() if f["kind"] not in ("none", "external")
        }
        assert activated == {f"k8s-rollout:kubecoder-{stage}/deployment/kubecoder-controller"}
        # Both stages' environments take Pilot's projects bearer, so a rotation writes both copies.
        assert bag["pilot-projects-token"]["kind"] == "copy:eso/prd/pilot/projects-token#token"
        assert bag["youtrack-mcp-token"]["kind"] == "copy:eso/prd/youtrack/prd/mcp#bearer-token"
        # Each stage's store environment syncs with that stage's Pilot.
        assert bag["pilot-sync-token"]["kind"] == f"copy:eso/prd/pilot/{stage}/sync#token"
        # kubecoder-mcp checks the token, and the environments that hold it restart with the
        # controller, which auto would leave running: its own pod doesn't read the Secret.
        assert entries[f"eso/prd/kubecoder/{stage}/mcp-auth-token"]["token"]["activate"] == (
            f"eso,k8s-rollout:kubecoder-{stage}/deployment/kubecoder-mcp,"
            f"kubecoder-{stage}/deployment/kubecoder-controller"
        )


def test_the_rotators_own_leaves_are_annotated(entries):
    approle = entries["iac/rotator-approle"]
    assert approle["secret_id"]["kind"] == "approle"
    assert approle["role_id"] == {"kind": "none"}
    assert approle["secret_id"]["args"] == {"role": "rotator", "delivery": "kv"}
    assert entries["iac/rotator-k8s-token"]["token"]["kind"] == "k8s-sa-token"
    assert entries["rotator/telegram"]["token"]["kind"] == "manual"
    assert entries["rotator/youtrack"]["token"]["kind"] == "youtrack-token"
    assert entries["rotator/youtrack-token/credentials"]["token"]["kind"] == "youtrack-token"
    assert entries["rotator/jenkins"]["token"]["kind"] == "jenkins-token"
    assert entries["rotator/jenkins"]["user"] == {"kind": "none"}
    assert entries["rotator/terraform/credentials"]["token"]["kind"] == "manual"
    assert entries["rotator/ssh-key/credentials"]["token"]["kind"] == "manual"
    for leaf in (
        "iac/rotator-approle",
        "iac/rotator-k8s-token",
        "rotator/telegram",
        "rotator/youtrack",
        "rotator/youtrack-token/credentials",
        "rotator/jenkins",
        "rotator/terraform/credentials",
        "rotator/ssh-key/credentials",
    ):
        scheduled = [f for f in entries[leaf].values() if is_scheduled(f["kind"])]
        assert [f["activate"] for f in scheduled] == ["none"], leaf


def test_the_markers_are_the_approles_the_bootstrap_tier_and_the_terraform_credentials(seed, store):
    want = {f"rotator/approle/{r}": "secret_id" for r in APPROLES}
    want |= {f"rotator/bootstrap/{b}": b for b in BOOTSTRAP}
    want |= {f"rotator/terraform/{at}": key for at, (key, *_) in TERRAFORM.items()}
    assert seed.markers == want
    for leaf, key in want.items():
        assert store[leaf] == [key], leaf


def test_every_approle_has_the_one_args_shape(entries):
    roles = {}
    for leaf, by_key in entries.items():
        for fields in by_key.values():
            if fields["kind"] == "approle":
                assert set(fields["args"]) == {"role", "delivery"}, leaf
                roles[fields["args"]["role"]] = fields["args"]["delivery"]
    assert roles == {
        "rotator": "kv",
        "eso": "k8s_secret=external-secrets-prd/openbao-eso-approle",
        "eso-dev": "k8s_secret=dev:external-secrets-prd/openbao-eso-approle",
        "jenkins": "jenkins_credential=724520d1-a0c1-4fa3-8a9e-a027de7f469a",
        "backup": "playbook",
        "iac-agent": "manual=Paste it as OPENBAO_SECRET_ID in srviac /etc/iac/secrets.yaml",
        "openbao-admin": "manual=Re-vault it as openbao_admin_secret_id in Ansible "
        "inventories/prd/group_vars/openbao.yml and commit",
    }
    eso_dev = entries["rotator/approle/eso-dev"]["secret_id"]
    assert (eso_dev["interval"], eso_dev["activate"], eso_dev.get("notes")) == ("14d", "none", None)
    assert entries["rotator/approle/iac-agent"]["secret_id"]["interval"] == "90d"
    assert entries["rotator/approle/openbao-admin"]["secret_id"]["interval"] == "90d"
    assert (
        entries["rotator/approle/eso"]["secret_id"]["activate"]
        == "k8s-rollout:external-secrets-prd/deployment/external-secrets-prd"
    )


def test_every_terraform_marker_names_its_repo_application_keeper_and_secret(entries):
    terraform = {
        leaf: by_key
        for leaf, by_key in entries.items()
        if any(f["kind"] == "terraform" for f in by_key.values())
    }
    assert sorted(terraform) == sorted(f"rotator/terraform/{at}" for at in TERRAFORM)
    for at, (key, repo, path, secret, _) in TERRAFORM.items():
        app, keeper = at.split("/")
        args = {"repo": f"pvginkel/{repo}", "path": path, "app": app, "keeper": keeper}
        by_key = terraform[f"rotator/terraform/{at}"]
        assert list(by_key) == [key], at
        notes = by_key[key].get("notes")
        assert {k: v for k, v in by_key[key].items() if k != "notes"} == {
            "kind": "terraform",
            "args": args | {"secret": f"{app}/{secret}"},
            "interval": "never" if at in HELD else "14d",
            "activate": "none",
        }, at
        if at not in HELD:
            assert notes is None, at
            continue
        assert all(phrase in notes for phrase in HELD[at]), at
        assert notes.startswith("On hold: ") == app.startswith("pilot-"), at


def test_the_note_of_each_marker_of_pilot_dev_names_every_deployment_its_rotation_restarts(entries):
    for at, (key, *_, readers) in TERRAFORM.items():
        if at.startswith("pilot-dev/"):
            notes = entries[f"rotator/terraform/{at}"][key]["notes"]
            assert re.findall(r"deployment/([\w-]+)", notes) == list(readers), at


@pytest.mark.parametrize("at", sorted(TERRAFORM))
def test_a_terraform_marker_takes_the_keeper_file_its_application_s_hook_reads(entries, at):
    # The Application as the releases chart renders it, which prd's Applications held on
    # 2026-10-11: hook.path only for an app in a directory of its repo, and an upstream app's
    # multi-source, its hook's parameters on its third source, as grafana-prd's on 2026-11-21. Two
    # follow prd, as kubecoder-prd's and pilot-prd's on 2027-01-01.
    key, repo, path, _, _ = TERRAFORM[at]
    app = at.split("/")[0]
    stage = app.rsplit("-", 1)[1]
    hook = {"repo": f"https://github.com/pvginkel/{repo}.git", "stage": stage}
    if path:
        hook["path"] = path
    upstream = app in UPSTREAM
    follows = "prd" if app in PROMOTED else "main"
    application = argo_application(app, hook=hook, upstream=upstream, follows=follows)
    assert ("sources" in application["spec"]) == upstream
    keeper = Keeper.of(entries[f"rotator/terraform/{at}"][key]["args"])
    where = f"{path}/" if path else ""
    assert keeper_file(application, keeper) == (f"{where}config/{stage}/rotation.tfvars", follows)


@pytest.mark.parametrize("at", sorted(TERRAFORM))
def test_against_a_snapshot_of_prd_a_terraform_marker_commits_syncs_proves_restarts_and_stamps(
    seed, at, tmp_path
):
    key, _, _, secret, readers = TERRAFORM[at]
    app, keeper = at.split("/")
    path = tmp_path / "snapshot.json"
    deployments = [
        ("deployments", workload("Deployment", ns, name, pod_spec(env=read), app=ns))
        for (ns, name), read in PRD.items()
    ]
    path.write_text(json.dumps(snapshot(deployments)))
    cluster = Cluster.of_snapshot(path)
    kinds = registry.load()
    store = ann.offline_store(Path(str(ann.DEFAULT_KEYS)), seed, print)
    result = aud.audit(store, cluster, kinds)
    plan = make(kinds, f"rotator/terraform/{at}", "terraform", [key], result, cluster)
    assert [step.id for step in plan.steps] == [
        f"terraform.marker:{key}",
        f"terraform.commit_keeper:{app}/{keeper}",
        f"argocd.sync:{app}",
        f"terraform.prove_remint:{app}/{secret}",
        "kv.write",
        *(f"k8s.rollout:{app}/deployment/{name}" for name in readers),
        "kv.stamp",
    ]
    assert plan.steps[2].healthy == (not readers)
    assert not plan.needs_operator
