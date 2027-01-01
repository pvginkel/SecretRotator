"""The Secret Rotator bot (design §3.6): messages into the Homelab Alerts group through Telegram's
Bot API, with the bot's token from rotator/telegram. Plain text, no parse mode, so nothing a path
or an error holds needs escaping. The token is part of every request's URL: no error names it."""

import json
from collections.abc import Callable, Iterable

from secret_rotator import exchange

ADDR = "https://api.telegram.org"
TOKEN = ("rotator/telegram", "token")  # the leaf and key of the bot's token
LIMIT = 4096  # the characters one message holds


class TelegramError(exchange.RequestFailed):
    """A message Telegram did not take, or did not answer."""

    @classmethod
    def lost(cls, what: str, e: Exception) -> "TelegramError":
        """By the type of e alone, whose words may hold the URL."""
        return cls(f"{what}: transport error: {type(e).__name__}")


def chunks(text: str) -> list[str]:
    """The text in messages of at most LIMIT characters, split between lines where one can be."""
    out: list[str] = []
    current = ""
    for line in text.split("\n"):
        while len(line) > LIMIT:
            if current:
                out.append(current)
                current = ""
            out.append(line[:LIMIT])
            line = line[LIMIT:]
        joined = f"{current}\n{line}" if current else line
        if len(joined) > LIMIT:
            out.append(current)
            joined = line
        current = joined
    return [*out, current] if current else out


class Telegram:
    def __init__(self, token: str, chat_id: int, opener: Callable | None = None):
        self.token = token
        self.chat_id = chat_id
        self.open = opener or exchange.opener()

    def send(self, text: str) -> None:
        for chunk in chunks(text):
            self._post(chunk)

    def _post(self, text: str) -> None:
        body = {"chat_id": self.chat_id, "text": text, "disable_web_page_preview": True}
        answer = exchange.send(
            self.open,
            TelegramError,
            "sendMessage",
            "POST",
            f"{ADDR}/bot{self.token}/sendMessage",
            json.dumps(body).encode(),
            {"Content-Type": "application/json"},
        )
        if not answer.ok:
            raise answer.failed(answer.said().get("description"))


def failed(plan: str, keys: Iterable[str], step: str, error: str, *, rollback: bool = False) -> str:
    """The message of one failure, of a plan or of its rollback (design R66)."""
    what = f"The rollback of the {plan}" if rollback else f"The {plan}"
    return f"{what} ({', '.join(keys)}) failed at {step}: {error}"


def backup_failed(parts: Iterable[str]) -> str:
    """The message of a backup that failed: each part that did, as the backup says it
    (Backup.take)."""
    told = [f"• {part}" for part in parts]
    return "\n".join(["The backup failed, and the next run takes it again:", *told])
