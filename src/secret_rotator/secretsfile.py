"""srviac's /etc/iac/secrets.yaml, rendered: the file every iac container starts from (Ansible
support/iac-agent/etc/iac/secrets.example.yaml), with each `!bao <mount>/<path>#<key>` reference
replaced by the value OpenBao holds. `iac-impl` starts from a rendered file without asking OpenBao,
so it is what a cold boot needs. Everything but the references stays as the file has it, comments
included. The rendered text is secret: no error here holds any of it, nor the text of the file."""

from collections.abc import Callable, Iterator
from pathlib import Path

import yaml

from secret_rotator.contract import MOUNT
from secret_rotator.inventory import Inventory
from secret_rotator.openbao import OpenBao
from secret_rotator.sshsteps import Ssh
from secret_rotator.vmsteps import said

PATH = "/etc/iac/secrets.yaml"
HOST = "iac_agent"  # the inventory's group of the one host that has it, srviac
TAG = "!bao"
# Where `secret-rotator render` leaves the rendered file: the iac container's own tmpfs, which goes
# with the container.
RENDERED = Path("/dev/shm/secrets.yaml")


class SecretsFileError(Exception):
    """Why the file is not rendered, in one sentence."""


def fetch(ssh: Ssh, inventory: Inventory) -> str:
    """The file as it stands on srviac. Never the one of the running container: its bind mount keeps
    the file it was started with once another is put in its place."""
    (host,) = inventory.hosts(HOST)
    ran, text = ssh.read(host, ("sudo", "-n", "cat", PATH))
    if ran.code != 0:
        raise SecretsFileError(f"{PATH} cannot be read on {host}: {said(ran, ssh.bound)}")
    return text


def render(text: str, bao: OpenBao) -> str:
    """The file's text with the value of each reference in its place. Refused, with nothing
    rendered, when one cannot be resolved, and when there is none: that is a cold boot's file, whose
    values are as old as the outage."""
    nodes = list(_references(_parsed(yaml.compose, text, yaml.SafeLoader), set()))
    if not nodes:
        raise SecretsFileError(
            f"{PATH} has no {TAG} reference: it is a cold boot's, still in place of the file with "
            f"the references"
        )
    values = _resolved(nodes, bao)
    out, at = [], 0
    for node in nodes:
        out += [text[at : node.start_mark.index], _quoted(values[node.value])]
        at = node.end_mark.index
    rendered = "".join([*out, text[at:]])
    if _read(rendered, {}) != _read(text, values):
        raise SecretsFileError(f"{PATH} rendered does not read as the file does resolved")
    return rendered


def _references(node: yaml.Node | None, seen: set[int]) -> Iterator[yaml.ScalarNode]:
    """The references below the node, in the file's order, an aliased one once."""
    if node is None or id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.ScalarNode):
        if node.tag == TAG:
            yield node
    elif isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            yield from _references(key, seen)
            yield from _references(value, seen)
    else:
        for item in node.value:
            yield from _references(item, seen)


def _resolved(nodes: list[yaml.ScalarNode], bao: OpenBao) -> dict[str, str]:
    """Each reference's value, each leaf read once. What iac-impl refuses is refused here."""
    leaves: dict[str, dict] = {}
    values: dict[str, str] = {}
    for node in nodes:
        if node.value in values:
            continue
        line = node.start_mark.line + 1
        head, _, key = node.value.rpartition("#")
        mount, _, leaf = head.partition("/")
        if not (mount and leaf and key):
            raise SecretsFileError(
                f"{PATH}, line {line}: a {TAG} reference that is not <mount>/<path>#<key>"
            )
        if mount != MOUNT:
            raise SecretsFileError(
                f"{PATH}, line {line}: a reference to the mount {mount}, and the rotator reads "
                f"{MOUNT} alone"
            )
        if leaf not in leaves:
            version = bao.read(leaf)
            if version is None:
                raise SecretsFileError(f"{PATH}, line {line}: {leaf} has no current version")
            leaves[leaf] = version.data
        value = leaves[leaf].get(key)
        if not isinstance(value, str):
            raise SecretsFileError(
                f"{PATH}, line {line}: {leaf} holds no {key}, or one that is no text"
            )
        values[node.value] = value
    return values


def _quoted(value: str) -> str:
    """The value as a double-quoted YAML scalar on one line, whatever it holds."""
    return yaml.safe_dump(value, default_style='"', width=float("inf")).removesuffix("\n")


def _read(text: str, values: dict[str, str]) -> object:
    """What the text reads as, each reference as its value."""

    class Loader(yaml.SafeLoader):
        pass

    Loader.add_constructor(TAG, lambda loader, node: values[node.value])
    return _parsed(yaml.load, text, Loader)


def _parsed(parse: Callable, text: str, loader: type[yaml.SafeLoader]) -> object:
    """What parse makes of the text. PyYAML's own words for one that is no YAML quote it."""
    try:
        return parse(text, Loader=loader)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = "" if mark is None else f", line {mark.line + 1}"
        raise SecretsFileError(f"{PATH}{where}: not YAML the rotator can read") from None
