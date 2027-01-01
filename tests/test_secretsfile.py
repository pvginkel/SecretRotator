"""srviac's secrets.yaml rendered: every value as iac-impl would resolve it, whatever it holds, the
rest of the file as it stands, and nothing rendered from a reference that cannot be resolved, a
cold boot's file or one that is no YAML; no error holds any of it."""

import subprocess

import pytest
import yaml
from fake_openbao import FakeOpenBao
from plans import client

from secret_rotator.openbao import OpenBaoError
from secret_rotator.secretsfile import SecretsFileError, render
from secret_rotator.sshsteps import generate

AGENT = "0123456789abcdef" * 4
SSH_KEY = generate()
# The shape of Ansible's support/iac-agent/etc/iac/secrets.example.yaml.
FILE = f"""\
# Values resolve in one of two ways — a literal, or `!bao mount/path#key`.
repos:
  - Ansible

env:
  - name: OPENBAO_SECRET_ID
    value: LITERAL-secret-id
  # MUST be a literal: `!bao` here would reach the controller as it stands.
  - name: JENKINS_AGENT_SECRET
    value: {AGENT}
  - name: TF_VAR_proxmox_insecure
    value: "true"
  - name: TF_VAR_proxmox_password
    value: !bao kv/iac/proxmox#password   # bpg/proxmox
  - name: SECRET_ROTATOR_ROLE_ID
    value: !bao kv/iac/rotator-approle#role_id
  - {{name: SECRET_ROTATOR_SECRET_ID, value: !bao kv/iac/rotator-approle#secret_id}}

files:
  - path: /root/.ssh/id_ed25519_ansible
    content: !bao kv/iac/ansible-ssh-key#private
    mode: "0600"
  - path: /etc/iac/again
    content: !bao "kv/iac/proxmox#password"
    mode: "0644"
"""
VALUES = {
    "iac/proxmox": {"password": "p\"a\\s: #w'o{r}d %"},
    "iac/rotator-approle": {"role_id": "SECRET-role-id", "secret_id": "0e1234"},
    "iac/ansible-ssh-key": {"private": SSH_KEY, "public": "ssh-ed25519 AAAA ansible"},
}


def store(**changes):
    leaves = VALUES | {path.replace("__", "/"): data for path, data in changes.items()}
    return FakeOpenBao({path: {"data": data, "meta": {}} for path, data in leaves.items()})


def rendered(text=FILE, **changes):
    return render(text, client(store(**changes)))


def env_of(text):
    return {entry["name"]: entry["value"] for entry in yaml.safe_load(text)["env"]}


def refusal(text=FILE, **changes):
    with pytest.raises(SecretsFileError) as e:
        rendered(text, **changes)
    return str(e.value)


class TestTheValues:
    def test_every_reference_reads_as_what_openbao_holds_and_the_literals_as_they_were(self):
        doc = yaml.safe_load(rendered())  # no reference is left: SafeLoader knows no !bao
        assert env_of(rendered()) == {
            "OPENBAO_SECRET_ID": "LITERAL-secret-id",
            "JENKINS_AGENT_SECRET": AGENT,
            "TF_VAR_proxmox_insecure": "true",
            "TF_VAR_proxmox_password": VALUES["iac/proxmox"]["password"],
            "SECRET_ROTATOR_ROLE_ID": "SECRET-role-id",
            "SECRET_ROTATOR_SECRET_ID": "0e1234",
        }
        assert doc["repos"] == ["Ansible"]
        assert doc["files"] == [
            {"path": "/root/.ssh/id_ed25519_ansible", "content": SSH_KEY, "mode": "0600"},
            {
                "path": "/etc/iac/again",
                "content": VALUES["iac/proxmox"]["password"],
                "mode": "0644",
            },
        ]

    def test_everything_but_the_references_stays_byte_for_byte(self):
        before, after = FILE.splitlines(), rendered().splitlines()
        assert len(before) == len(after)  # a value of several lines takes one, escaped
        changed = [(b, a) for b, a in zip(before, after, strict=True) if b != a]
        assert all("!bao kv/" in b or '!bao "kv/' in b for b, _ in changed) and len(changed) == 5
        assert after[13].endswith("   # bpg/proxmox")

    @pytest.mark.parametrize(
        "value",
        [
            "",
            " ",
            "null",
            "true",
            "0123",
            "1e5",
            "2027-01-01",
            "- a",
            "a: b # c",
            "!bao kv/x#y",
            "*alias",
            "%TAG",
            "'",
            '"',
            "\\n",
            "line one\nline two",
            "trailing newlines\n\n",
            "\n leading",
            "windows\r\nlines\r\n",
            "tab\tand\x07bell\x7f",
            "é — 🔑 \u2028\x85\ufeff",
            "x " * 400,
        ],
    )
    def test_a_value_is_read_back_exactly_whatever_it_holds(self, value):
        after = rendered(iac__proxmox={"password": value})
        assert env_of(after)["TF_VAR_proxmox_password"] == value
        assert yaml.safe_load(after)["files"][1]["content"] == value

    def test_yq_takes_the_agent_s_secret_from_it_as_srviac_s_scripts_do(self, tmp_path):
        """Ansible support/iac-agent/bin/jenkins-agent-launch.sh and install.sh."""
        path = tmp_path / "secrets.yaml"
        path.write_text(rendered(iac__proxmox={"password": 'x\n"y": z'}))
        query = '.env[] | select(.name == "JENKINS_AGENT_SECRET") | .value'
        ran = subprocess.run(["yq", "-r", query, str(path)], capture_output=True, text=True)
        assert ran.stdout == f"{AGENT}\n", ran.stderr

    def test_a_leaf_is_read_once_so_its_keys_are_of_one_version(self):
        bao = store()
        render(FILE, client(bao))
        reads = [path for method, path, *_ in bao.requests if method == "GET"]
        assert sorted(reads) == [f"kv/data/{leaf}" for leaf in sorted(VALUES)]


class TestTheRefusals:
    def test_a_file_without_a_reference_is_a_cold_boot_s(self):
        """Its comments may still name the tag."""
        assert refusal(rendered()) == (
            "/etc/iac/secrets.yaml has no !bao reference: it is a cold boot's, still in place of "
            "the file with the references"
        )

    def test_a_leaf_that_is_gone_or_deleted(self):
        why = "/etc/iac/secrets.yaml, line 14: iac/proxmox has no current version"
        assert refusal(iac__proxmox=None) == why
        bao = store()
        del bao.leaves["iac/proxmox"]
        with pytest.raises(SecretsFileError, match=why):
            render(FILE, client(bao))

    @pytest.mark.parametrize("data", [{"other": "SECRET-x"}, {"password": 7}])
    def test_a_key_that_is_missing_or_no_text(self, data):
        assert refusal(iac__proxmox=data) == (
            "/etc/iac/secrets.yaml, line 14: iac/proxmox holds no password, or one that is no text"
        )

    def test_a_leaf_openbao_refuses(self):
        bao = store()
        bao.refuse["GET", "kv/data/iac/proxmox"] = 403
        with pytest.raises(
            OpenBaoError, match="GET kv/data/iac/proxmox: HTTP 403: .*permission denied"
        ):
            render(FILE, client(bao))

    @pytest.mark.parametrize("reference", ["SECRET", "kv/SECRET", "kv#SECRET", "kv/SECRET#"])
    def test_a_reference_of_another_shape_is_named_by_its_line_alone(self, reference):
        why = refusal(FILE.replace("kv/iac/proxmox#password  ", f"{reference}  "))
        assert why == (
            "/etc/iac/secrets.yaml, line 14: a !bao reference that is not <mount>/<path>#<key>"
        )

    def test_another_mount(self):
        why = refusal(FILE.replace("kv/iac/proxmox#password  ", "pki/iac/x#y  "))
        assert why == (
            "/etc/iac/secrets.yaml, line 14: a reference to the mount pki, and the rotator reads "
            "kv alone"
        )

    @pytest.mark.parametrize(
        "line",
        [
            "    value: *SECRET",  # a password that begins with an asterisk, unquoted
            "    value: !SECRET x",
            "    value: 'SECRET",
            "    value: SECRET: x",
            "    value: &a !bao kv/iac/proxmox#password\n  - *a",  # an anchor would be lost
        ],
    )
    def test_a_text_that_does_not_read_is_named_by_its_line_and_never_quoted(self, line):
        why = refusal(FILE.replace("    value: LITERAL-secret-id", line))
        assert why.startswith("/etc/iac/secrets.yaml, line ") and "SECRET" not in why
        assert why.endswith(": not YAML the rotator can read")
