"""Secret handles: credentials never appear in model I/O.

The model only ever sees opaque handles (`sh_<32 hex>`) or `[REDACTED_OVERLAP]` when
two distinct secrets partially overlap in tool output. Each handle is bound to one
`(audience, sink)` and is resolved only inside `egress`, whose resolved payload goes
to the network and never back to the transcript. Cross-audience/cross-sink containment
collisions are rejected at registration, and any unauthorized, unknown, or ambiguous
handle (or raw cross-binding secret) fails closed at `egress` with a constant,
zero-oracle error message.
"""

from __future__ import annotations

import re
import secrets as _rand
from typing import Any

RAW_HANDLE = re.compile(r"sh_[0-9a-f]{32}")
OVERLAP_MARKER = "[REDACTED_OVERLAP]"
MIN_SECRET = 16
_ID_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_UNIFORM_ERR = "unauthorized or unknown secret handle"


class SecretBindingError(PermissionError):
    pass


def _plain_str(s: Any, what: str) -> str:
    if type(s) is not str:
        raise TypeError(f"{what} must be a plain str")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{what} contains invalid UTF-8") from exc
    return s


class SecretVault:
    def __init__(self) -> None:
        self._by_handle: dict[str, tuple[str, str, str]] = {}  # handle -> (secret, audience, sink)
        self.transcript: list[str] = []  # everything the model reads or writes

    def put(self, secret: str, audience: str, sink: str) -> str:
        _plain_str(secret, "secret")
        _plain_str(audience, "audience")
        _plain_str(sink, "sink")
        if len(secret) < MIN_SECRET:
            raise ValueError("secrets shorter than 16 chars are not supported")
        if not audience or not sink:
            raise ValueError("audience and sink must be non-empty strings")
        for h_ex, (s_ex, aud_ex, snk_ex) in self._by_handle.items():
            if (s_ex, aud_ex, snk_ex) == (secret, audience, sink):
                return h_ex
            if (aud_ex, snk_ex) != (audience, sink) and (secret in s_ex or s_ex in secret):
                raise ValueError("secret collides or overlaps by containment across different (audience, sink) bindings")
        handle = "sh_" + _rand.token_hex(16)
        self._by_handle[handle] = (secret, audience, sink)
        return handle

    def redact(self, text: str) -> str:
        _plain_str(text, "text")
        # Locate every secret occurrence in original text and merge overlapping spans.
        # Emit a resolvable handle iff a single secret covers the entire merged span;
        # emit OVERLAP_MARKER on partial overlaps so egress never sends truncated secrets.
        # shortcut: exact-match only; encoded forms (base64, url) need Track 09 decoding.
        spans: list[tuple[int, int, str]] = []
        for h, (s, _, _) in self._by_handle.items():
            i = text.find(s)
            while i != -1:
                spans.append((i, i + len(s), h))
                i = text.find(s, i + 1)
        if not spans:
            return text
        spans.sort(key=lambda x: (x[0], -x[1], x[2]))
        out: list[str] = []
        pos, idx = 0, 0
        while idx < len(spans):
            cs, ce, ch = spans[idx]
            ambiguous = False
            idx += 1
            while idx < len(spans) and spans[idx][0] < ce:
                if spans[idx][1] > ce:
                    ce = spans[idx][1]
                    ambiguous = True
                idx += 1
            out.append(text[pos:cs])
            out.append(OVERLAP_MARKER if ambiguous else ch)
            pos = ce
        out.append(text[pos:])
        return "".join(out)

    def to_model(self, tool_output: str) -> str:
        text = self.redact(tool_output)
        self.transcript.append(text)
        return text

    def from_model(self, model_output: str) -> str:
        text = self.redact(model_output)  # model can only echo what it saw, but be strict
        self.transcript.append(text)
        return text

    def egress(self, sink: str, audience: str, payload: str) -> str:
        """Resolve handles for the wire. Returns the resolved payload (never logged)."""
        _plain_str(sink, "sink")
        _plain_str(audience, "audience")
        _plain_str(payload, "payload")
        if not sink or not audience or OVERLAP_MARKER in payload:
            raise SecretBindingError(_UNIFORM_ERR)
        for s_ex, aud_ex, snk_ex in self._by_handle.values():
            if (aud_ex, snk_ex) != (audience, sink) and s_ex in payload:
                raise SecretBindingError(_UNIFORM_ERR)

        def resolve(m: re.Match) -> str:
            tok = m.group(0)
            bound = self._by_handle.get(tok)
            if bound is not None:
                secret, aud, snk = bound
                if (aud, snk) != (audience, sink):
                    raise SecretBindingError(_UNIFORM_ERR)
                return secret
            left_ok = m.start() == 0 or payload[m.start() - 1] not in _ID_CHARS
            right_ok = m.end() == len(payload) or payload[m.end()] not in _ID_CHARS
            if left_ok and right_ok:
                raise SecretBindingError(_UNIFORM_ERR)
            return tok

        return RAW_HANDLE.sub(resolve, payload)
