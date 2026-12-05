"""Keep secrets from leaving the server.

Two layers:

1. ``redact`` replaces the value of every option whose *name* marks it as a secret
   (``key``, ``psk``, ``password`` ...) with ``"***"``, and remembers the value it hid.
2. ``scrub`` replaces every remembered secret *value* wherever it appears, in any string,
   under any key. That catches a secret that turns up somewhere unexpected, such as a
   log line or a field this code has never seen.

Every tool result goes through both before it is returned, and the package's log handler
scrubs too.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

MASK = "***"

# UCI option names that hold secrets. Compared case-insensitively.
SECRET_OPTIONS = frozenset(
    {
        "key",
        "psk",
        "password",
        "sae_password",
        "auth_secret",
        "acct_secret",
        "priv_key",
        "private_key",
        "preshared_key",
    }
)

# Values this short are not worth scrubbing as substrings (they would mangle ordinary text,
# e.g. a WEP key index "1"). They are still masked by name.
MIN_SCRUB_LEN = 6


def is_secret_name(name: str) -> bool:
    return name.lower() in SECRET_OPTIONS


class SecretStore:
    """The secret values seen so far. Thread-safe; values are never exposed."""

    def __init__(self) -> None:
        self._values: set[str] = set()
        self._lock = threading.Lock()

    def add(self, value: Any) -> None:
        if isinstance(value, list):
            for v in value:
                self.add(v)
            return
        if value is None:
            return
        s = str(value)
        if len(s) >= MIN_SCRUB_LEN:
            with self._lock:
                self._values.add(s)

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)

    def scrub_text(self, text: str) -> str:
        with self._lock:
            values = sorted(self._values, key=len, reverse=True)
        for v in values:
            if v in text:
                text = text.replace(v, MASK)
        return text


def redact(obj: Any, store: SecretStore | None = None) -> Any:
    """Return a copy of ``obj`` with secret-named options masked."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and is_secret_name(k) and not isinstance(v, (dict, bool)):
                if store is not None:
                    store.add(v)
                out[k] = MASK
            else:
                out[k] = redact(v, store)
        return out
    if isinstance(obj, list):
        return [redact(v, store) for v in obj]
    return obj


def scrub(obj: Any, store: SecretStore) -> Any:
    """Return a copy of ``obj`` with every known secret value masked, keys included."""
    if isinstance(obj, str):
        return store.scrub_text(obj)
    if isinstance(obj, dict):
        return {scrub(k, store) if isinstance(k, str) else k: scrub(v, store) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v, store) for v in obj]
    return obj


def clean(obj: Any, store: SecretStore) -> Any:
    """Both layers: mask by name (learning the values), then mask by value."""
    return scrub(redact(obj, store), store)


class ScrubFilter(logging.Filter):
    """Log filter that masks known secret values in the formatted message."""

    def __init__(self, store: SecretStore) -> None:
        super().__init__()
        self.store = store

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        cleaned = self.store.scrub_text(msg)
        if cleaned != msg:
            record.msg, record.args = cleaned, None
        return True
