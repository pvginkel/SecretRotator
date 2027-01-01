"""The keeper file, config/<stage>/rotation.tfvars: one rotation_epoch map of keeper name to value,
which the hook passes to its Terraform. The kind rewrites it whole in the form `terraform fmt`
leaves unchanged, since every deploy repo's lint runs `terraform fmt -check -recursive`: the keys
quoted and sorted, their `=` aligned, an empty map on one line. Leading comment lines are kept.

A new value is a later time than the one it replaces, each as `2026-10-05T02:00:01Z`, so the text of
the later one sorts after the other's."""

import re

from secret_rotator.model import StepFailed

VARIABLE = "rotation_epoch"
FILE = re.compile(
    rf"(?P<head>(?:[ \t]*(?:#[^\n]*)?\n)*){VARIABLE}[ \t]*=[ \t]*\{{(?P<body>[^{{}}]*)\}}\s*"
)
ENTRY = re.compile(
    r'\s*(?:"(?P<quoted>[^"\\]+)"|(?P<bare>[A-Za-z_][A-Za-z0-9_-]*))\s*=\s*"(?P<value>[^"\\]*)"\s*'
)


def parse(text: str) -> tuple[str, dict[str, str]]:
    """The file's leading comment lines and its map; ValueError when it is not one rotation_epoch
    map of quoted values."""
    found = FILE.fullmatch(text)
    if found is None:
        raise ValueError(f"not one `{VARIABLE} = {{ … }}` map")
    epochs: dict[str, str] = {}
    for line in found["body"].splitlines():
        if not line.strip():
            continue
        entry = ENTRY.fullmatch(line)
        if entry is None:
            raise ValueError(f"{line.strip()!r} is not a keeper with a quoted value")
        epochs[entry["quoted"] or entry["bare"]] = entry["value"]
    return found["head"], epochs


def render(head: str, epochs: dict[str, str]) -> str:
    if not epochs:
        return f"{head}{VARIABLE} = {{}}\n"
    width = max(len(name) for name in epochs) + 2
    lines = [f'  {f'"{name}"':<{width}} = "{epochs[name]}"\n' for name in sorted(epochs)]
    return f"{head}{VARIABLE} = {{\n{''.join(lines)}}}\n"


def _read(where: str, held: str) -> tuple[str, dict[str, str]]:
    try:
        return parse(held)
    except ValueError as e:
        raise StepFailed(f"{where}: {e}") from None


def renewed(where: str, held: str, name: str, value: str) -> str:
    """The file with the keeper at the new value; where: the file, in the words a failure names it
    by. StepFailed when the value does not sort after the one the file holds, so that the file never
    held it."""
    head, epochs = _read(where, held)
    current = epochs.get(name)
    if current is not None and current >= value:
        raise StepFailed(
            f"{where} holds {name} = {current}, which does not sort before the new {value}: a "
            f"value it held re-mints nothing"
        )
    return render(head, epochs | {name: value})


def merged(where: str, held: str, name: str, value: str) -> str:
    """The file with the keeper at the newer of the value and the one the file holds."""
    head, epochs = _read(where, held)
    return render(head, epochs | {name: max(value, epochs.get(name, value))})
