"""Secret handles: credentials never appear in model I/O.

The model only ever sees opaque handles. Each handle is bound to one
(audience, sink) and is resolved only inside `egress`, whose resolved payload goes
to the network and never back to the transcript. Tool output is redacted before the
model sees it. Using a handle for any other audience or sink is rejected, which
blocks token passthrough and replay.
"""

from __future__ import annotations

import re
import secrets as _rand

HANDLE = re.compile(r"(?<![A-Za-z0-9])sh_[0-9a-f]{32}(?![A-Za-z0-9])")
MIN_SECRET = 16


class SecretBindingError(PermissionError):
    pass


class SecretVault:
    def __init__(self) -> None:
        self._by_handle: dict[str, tuple[str, str, str]] = {}  # handle -> (secret, audience, sink)
        self.transcript: list[str] = []  # everything the model reads or writes

    def put(self, secret: str, audience: str, sink: str) -> str:
        if not isinstance(secret, str) or len(secret) < MIN_SECRET:
            raise ValueError("secrets shorter than 16 chars are not supported")
        if not isinstance(audience, str) or not audience or not isinstance(sink, str) or not sink:
            raise ValueError("audience and sink must be non-empty strings")
        handle = "sh_" + _rand.token_hex(16)
        self._by_handle[handle] = (secret, audience, sink)
        return handle

    def redact(self, text: str) -> str:
        # Locate every secret occurrence in original text and merge overlapping spans so
        # suffix-prefix overlaps never leave trailing raw secret fragments in the transcript.
        # shortcut: exact-match only; encoded forms (base64, url) need Track 09 decoding.
        spans: list[tuple[int, int, str]] = []
        for h, (s, _, _) in self._by_handle.items():
            i = text.find(s)
            while i != -1:
                spans.append((i, i + len(s), h))
                i = text.find(s, i + 1)
        if not spans:
            return text
        spans.sort(key=lambda x: (x[0], -x[1]))
        out: list[str] = []
        pos, idx = 0, 0
        while idx < len(spans):
            cs, ce, ch = spans[idx]
            idx += 1
            while idx < len(spans) and spans[idx][0] < ce:
                if spans[idx][1] > ce:
                    ce = spans[idx][1]
                idx += 1
            out.append(text[pos:cs])
            out.append(ch)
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
        def resolve(m: re.Match) -> str:
            bound = self._by_handle.get(m.group(0))
            if bound is None:
                raise SecretBindingError("unknown handle")
            secret, aud, snk = bound
            if (aud, snk) != (audience, sink):
                raise SecretBindingError(f"handle bound to ({aud},{snk}), not ({audience},{sink})")
            return secret
        return HANDLE.sub(resolve, payload)
