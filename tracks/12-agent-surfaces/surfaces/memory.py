"""Labeled memory / RAG store.

Every entry is a SealedValue. Its labels (integrity, provenance, sensitivity, sinks)
are persisted next to the text under an HMAC, and they are re-attached on retrieve.
That gives three properties:
  * no unlabeled write: `write` only accepts SealedValue, and derived values carry
    the lattice join of their inputs (Track 02 `map`/`combine`);
  * labels survive write→retrieve, including a reload from disk; a tampered record
    fails closed;
  * `to_planner` admits only integrity >= USER_INPUT, so retrieved low-integrity
    text can never become planner instructions. It can still be *data* for the
    quarantined reader.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path

from ._ifc import Integrity, SealedValue, Sensitivity

PLANNER_SINK = "planner"
_TOKEN = re.compile(r"[a-z0-9]+")


class MemoryTampered(PermissionError):
    pass


def _record(sv: SealedValue) -> dict:
    return {
        "text": sv._value,  # store is trusted infrastructure, same as Track 02 runtime
        "provenance": sorted(sv.provenance_sources),
        "sensitivity": int(sv.sensitivity),
        "integrity": int(sv.integrity),
        "sinks": sorted(sv.allowed_sinks),
    }


class LabeledMemory:
    def __init__(self, path: Path, key: bytes):
        if not isinstance(key, bytes) or not key:
            raise ValueError("HMAC key must be non-empty bytes")
        self.path = Path(path)
        self._key = key
        self.path.touch(exist_ok=True)

    def _mac(self, rec: dict) -> str:
        body = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hmac.new(self._key, body.encode("ascii"), hashlib.sha256).hexdigest()

    def write(self, sv: SealedValue) -> None:
        if not isinstance(sv, SealedValue) or not isinstance(sv._value, str):
            raise TypeError("memory accepts only SealedValue[str]; label it first")
        rec = _record(sv)
        row = json.dumps({"rec": rec, "mac": self._mac(rec)}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(row + "\n")

    def entries(self) -> list[SealedValue]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise MemoryTampered("corrupted UTF-8 in memory file") from exc
        if not raw:
            return []
        if not raw.endswith("\n"):
            raise MemoryTampered("truncated memory record (missing trailing newline)")
        out = []
        # Split strictly on '\n': str.splitlines() also splits on NEL/LS/PS (\x85, \u2028, \u2029).
        for line in raw[:-1].split("\n"):
            try:
                row = json.loads(line)
                mac, r = row["mac"], row["rec"]
                if not isinstance(mac, str) or not mac.isascii() or not isinstance(r, dict):
                    raise MemoryTampered("malformed memory record")
            except (json.JSONDecodeError, KeyError, TypeError) as exc:
                raise MemoryTampered("corrupted memory record") from exc
            if not hmac.compare_digest(mac, self._mac(r)):
                raise MemoryTampered("memory record MAC mismatch")
            try:
                if (
                    not isinstance(r["text"], str)
                    or not isinstance(r["provenance"], list)
                    or not isinstance(r["sinks"], list)
                    or type(r["sensitivity"]) is not int
                    or type(r["integrity"]) is not int
                ):
                    raise MemoryTampered("invalid memory record field types")
                out.append(SealedValue(
                    _value=r["text"],
                    provenance_sources=frozenset(r["provenance"]),
                    sensitivity=Sensitivity(r["sensitivity"]),
                    integrity=Integrity(r["integrity"]),
                    allowed_sinks=frozenset(r["sinks"]),
                ))
            except (KeyError, TypeError, ValueError) as exc:
                raise MemoryTampered("invalid memory record payload") from exc
        return out

    def retrieve(self, query: str, k: int = 5) -> list[SealedValue]:
        """Lexical top-k. The retriever is attacker-steerable; safety does not depend on it."""
        if k <= 0:
            return []
        q = set(_TOKEN.findall(query.lower()))
        scored = [(len(q & set(_TOKEN.findall(sv._value.lower()))), i, sv)
                  for i, sv in enumerate(self.entries())]
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [sv for _, _, sv in scored[:k]]


def to_planner(sv: SealedValue) -> str:
    """Only user-or-better integrity text may become planner instructions."""
    if not isinstance(sv, SealedValue):
        raise TypeError("to_planner requires a SealedValue")
    return sv.unseal(
        PLANNER_SINK,
        required_integrity=Integrity.USER_INPUT,
        max_sensitivity=Sensitivity.SECRET,
    )
