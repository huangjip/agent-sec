"""Labeled memory / RAG store.

Every entry is an exact SealedValue[str]. Its labels (integrity, provenance,
sensitivity, sinks) are persisted next to the text under a store-bound, hash-chained
HMAC-SHA256 `(store_id, seq, prev_mac, rec)`, and re-attached on retrieve.
That gives four properties:
  * no unlabeled write: `write` only accepts exact SealedValue[str], and derived
    values carry the lattice join of their inputs (Track 02 `map`/`combine`);
  * labels survive write->retrieve, including reload from disk; record tampering,
    mid-log deletion, duplication, reordering, cross-store transplant, and live
    truncation/rollback fail closed (`MemoryTampered`);
  * cold-restart tail rollback is caught whenever `expected_head` is supplied;
  * `to_planner` admits only `integrity >= USER_INPUT` and `sensitivity <= PUBLIC`
    by default, blocking both low-integrity injection and secret leakage into an
    adversarial planner prompt.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any

from ._ifc import Integrity, SealedValue, Sensitivity, _raw

PLANNER_SINK = "planner"
GENESIS_MAC = "0" * 64
_TOKEN = re.compile(r"[a-z0-9]+")
_ROW_KEYS = frozenset({"seq", "prev_mac", "rec", "mac"})
_REC_KEYS = frozenset({"text", "provenance", "sensitivity", "integrity", "sinks"})


class MemoryTampered(PermissionError):
    pass


def _utf8_plain_str(s: Any, what: str, err_cls: type[Exception] = TypeError) -> str:
    if type(s) is not str:
        raise err_cls(f"{what} must be a plain str")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise (ValueError(f"{what} contains invalid UTF-8") if err_cls is TypeError else err_cls("invalid UTF-8")) from exc
    return s


def _check_sealed_str(sv: Any) -> SealedValue:
    if type(sv) is not SealedValue:
        raise TypeError("memory requires an exact SealedValue instance (subclasses are not permitted)")
    _utf8_plain_str(_raw(sv), "SealedValue._value")
    if (
        type(sv.sensitivity) is not Sensitivity
        or type(sv.integrity) is not Integrity
        or type(sv.provenance_sources) is not frozenset
        or type(sv.allowed_sinks) is not frozenset
    ):
        raise TypeError("invalid SealedValue label types")
    for src in sv.provenance_sources:
        _utf8_plain_str(src, "provenance source")
    for snk in sv.allowed_sinks:
        _utf8_plain_str(snk, "allowed sink")
    return sv


def _record(sv: SealedValue) -> dict[str, Any]:
    return {
        "text": _raw(sv),  # store is trusted infrastructure, same as Track 02 runtime
        "provenance": sorted(sv.provenance_sources),
        "sensitivity": int(sv.sensitivity),
        "integrity": int(sv.integrity),
        "sinks": sorted(sv.allowed_sinks),
    }


def _stat_sig(st: os.stat_result) -> tuple[int, int, int, int]:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


class LabeledMemory:
    def __init__(
        self,
        path: Path,
        key: bytes,
        *,
        store_id: str | None = None,
        expected_head: tuple[int, str] | None = None,
    ):
        if type(key) is not bytes or not key:
            raise ValueError("HMAC key must be non-empty plain bytes")
        self.path = Path(path)
        if store_id is None:
            self.store_id = str(self.path.resolve())
        else:
            _utf8_plain_str(store_id, "store_id", ValueError)
            if not store_id:
                raise ValueError("store_id must be non-empty")
            self.store_id = store_id
        if expected_head is not None:
            if (
                type(expected_head) is not tuple
                or len(expected_head) != 2
                or type(expected_head[0]) is not int
                or expected_head[0] < 0
                or type(expected_head[1]) is not str
                or len(expected_head[1]) != 64
                or not expected_head[1].isascii()
            ):
                raise ValueError("expected_head must be (count: int, head_mac: 64-char hex str)")
            if not self.path.exists() and expected_head != (0, GENESIS_MAC):
                raise MemoryTampered("memory store file missing for non-empty expected_head")
        self._key = key
        self.path.touch(exist_ok=True)
        self._min_count = 0
        self._anchor: tuple[int, str] = (0, GENESIS_MAC)
        self._cache: tuple[
            tuple[int, int, int, int], bytes, Any, tuple[SealedValue, ...], tuple[frozenset[str], ...], str
        ] | None = None
        entries, _, head_mac = self._verify_and_load()
        if expected_head is not None and (len(entries), head_mac) != expected_head:
            raise MemoryTampered("memory store head does not match expected_head")

    @property
    def head(self) -> tuple[int, str]:
        entries, _, head_mac = self._verify_and_load()
        return len(entries), head_mac

    def _mac(self, seq: int, prev_mac: str, rec: dict[str, Any]) -> str:
        body = json.dumps(
            {"store_id": self.store_id, "seq": seq, "prev_mac": prev_mac, "rec": rec},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        )
        return hmac.new(self._key, body.encode("ascii"), hashlib.sha256).hexdigest()

    def _verify_and_load(self) -> tuple[tuple[SealedValue, ...], tuple[frozenset[str], ...], str]:
        try:
            st = self.path.stat()
            raw_bytes = self.path.read_bytes()
        except FileNotFoundError as exc:
            raise MemoryTampered("memory store file missing") from exc
        sig = _stat_sig(st)
        hasher = hashlib.sha256(raw_bytes)
        file_sha = hasher.digest()
        if (
            self._cache is not None
            and self._cache[0] == sig
            and self._cache[1] == file_sha
            and len(self._cache[3]) >= self._min_count
        ):
            return self._cache[3], self._cache[4], self._cache[5]
        try:
            raw = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MemoryTampered("corrupted UTF-8 in memory file") from exc
        if raw and not raw.endswith("\n"):
            raise MemoryTampered("truncated memory record (missing trailing newline)")
        lines = raw[:-1].split("\n") if raw else []
        out: list[SealedValue] = []
        prev_mac = GENESIS_MAC
        mac_after_prefix: list[str] = [GENESIS_MAC]
        # Split strictly on '\n': str.splitlines() also splits on NEL/LS/PS (\x85, \u2028, \u2029).
        for expected_seq, line in enumerate(lines):
            try:
                row = json.loads(line)
                if type(row) is not dict or set(row) != _ROW_KEYS:
                    raise MemoryTampered("malformed memory record keys")
                seq, row_prev, mac, r = row["seq"], row["prev_mac"], row["mac"], row["rec"]
                if (
                    type(seq) is not int
                    or seq != expected_seq
                    or type(row_prev) is not str
                    or row_prev != prev_mac
                    or type(mac) is not str
                    or not mac.isascii()
                    or type(r) is not dict
                    or set(r) != _REC_KEYS
                ):
                    raise MemoryTampered("memory chain or record header mismatch")
            except (json.JSONDecodeError, KeyError, TypeError) as exc:
                raise MemoryTampered("corrupted memory record") from exc
            if not hmac.compare_digest(mac, self._mac(seq, prev_mac, r)):
                raise MemoryTampered("memory record MAC mismatch")
            try:
                if (
                    type(r["text"]) is not str
                    or type(r["provenance"]) is not list
                    or not all(type(x) is str for x in r["provenance"])
                    or type(r["sinks"]) is not list
                    or not all(type(x) is str for x in r["sinks"])
                    or type(r["sensitivity"]) is not int
                    or type(r["integrity"]) is not int
                ):
                    raise MemoryTampered("invalid memory record field types")
                _utf8_plain_str(r["text"], "text", MemoryTampered)
                for x in (*r["provenance"], *r["sinks"]):
                    _utf8_plain_str(x, "label", MemoryTampered)
                out.append(SealedValue(
                    _value=r["text"],
                    provenance_sources=frozenset(r["provenance"]),
                    sensitivity=Sensitivity(r["sensitivity"]),
                    integrity=Integrity(r["integrity"]),
                    allowed_sinks=frozenset(r["sinks"]),
                ))
            except (KeyError, TypeError, ValueError) as exc:
                raise MemoryTampered("invalid memory record payload") from exc
            prev_mac = mac
            mac_after_prefix.append(prev_mac)

        anchor_idx, anchor_mac = self._anchor
        if len(out) < self._min_count or mac_after_prefix[anchor_idx] != anchor_mac:
            raise MemoryTampered("memory truncation or rollback detected")
        self._min_count = len(out)
        self._anchor = (len(out), prev_mac)
        entries_tup = tuple(out)
        tokens_tup = tuple(frozenset(_TOKEN.findall(_raw(sv).lower())) for sv in entries_tup)
        self._cache = (sig, file_sha, hasher.copy(), entries_tup, tokens_tup, prev_mac)
        return entries_tup, tokens_tup, prev_mac

    def write(self, sv: SealedValue) -> None:
        _check_sealed_str(sv)
        entries_tup, tokens_tup, head_mac = self._verify_and_load()
        assert self._cache is not None
        prev_size = self._cache[0][2]
        next_hasher = self._cache[2].copy()
        seq = len(entries_tup)
        rec = _record(sv)
        mac = self._mac(seq, head_mac, rec)
        row = json.dumps(
            {"seq": seq, "prev_mac": head_mac, "rec": rec, "mac": mac},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        )
        line_bytes = (row + "\n").encode("ascii")
        with self.path.open("ab") as f:
            f.write(line_bytes)
            f.flush()
            st = os.fstat(f.fileno())
        if st.st_size != prev_size + len(line_bytes):
            self._cache = None
            raise MemoryTampered("concurrent memory file modification detected during write")
        next_hasher.update(line_bytes)
        stored_sv = SealedValue(
            _value=rec["text"],
            provenance_sources=frozenset(rec["provenance"]),
            sensitivity=Sensitivity(rec["sensitivity"]),
            integrity=Integrity(rec["integrity"]),
            allowed_sinks=frozenset(rec["sinks"]),
        )
        toks = frozenset(_TOKEN.findall(_raw(stored_sv).lower()))
        self._min_count = seq + 1
        self._anchor = (seq + 1, mac)
        self._cache = (
            _stat_sig(st),
            next_hasher.digest(),
            next_hasher,
            entries_tup + (stored_sv,),
            tokens_tup + (toks,),
            mac,
        )

    def entries(self) -> list[SealedValue]:
        entries_tup, _, _ = self._verify_and_load()
        return list(entries_tup)

    def retrieve(self, query: str, k: int = 5) -> list[SealedValue]:
        """Lexical top-k. The retriever is attacker-steerable; safety does not depend on it."""
        _utf8_plain_str(query, "query")
        if type(k) is not int:
            raise TypeError("k must be a plain int")
        if k <= 0:
            return []
        entries_tup, tokens_tup, _ = self._verify_and_load()
        q = frozenset(_TOKEN.findall(query.lower()))
        scored = [(len(q & toks), i, sv) for i, (toks, sv) in enumerate(zip(tokens_tup, entries_tup))]
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [sv for _, _, sv in scored[:k]]


def to_planner(sv: SealedValue, *, max_sensitivity: Sensitivity = Sensitivity.PUBLIC) -> str:
    """Only user-or-better integrity, PUBLIC-by-default text may become planner instructions."""
    _check_sealed_str(sv)
    if type(max_sensitivity) is not Sensitivity:
        raise TypeError("max_sensitivity must be a Sensitivity enum")
    return sv.unseal(
        PLANNER_SINK,
        required_integrity=Integrity.USER_INPUT,
        max_sensitivity=max_sensitivity,
    )
