"""Evasion-resistant Multi-Layer Surrogate Attribution Scanner (L1 / L2 / L3)."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass

from .surrogate import SurrogateVault, TwinRecord

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}(?:[\s:-]?[0-9a-fA-F]{2}){4,})(?![0-9a-fA-F])")
_KV_RE = re.compile(r"(?:[?&]|^)[A-Za-z0-9_.-]+=([^&\s]+)")
_GENERIC_SUFFIXES = {"ave", "blvd", "rd", "dr", "ln", "pkwy", "way", "ct", "st", "pl"}


@dataclass(frozen=True)
class Detection:
    layer: str
    entity_type: str
    twin_value: str
    transform: str
    confidence: float


@dataclass(frozen=True)
class _IndexedTwin:
    record: TwinRecord
    exact: str
    norm: str
    digits: str
    short_alpha: bool
    word_re: re.Pattern[str]
    tokens: tuple[str, ...]
    email_local: str | None


def _norm(text: str) -> str:
    return re.sub(r"[\s\-_.,:/()@+'\"\\]+", "", text.lower())


def _is_mostly_printable(text: str) -> bool:
    if len(text) < 4:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _extract_leaf_strings(payload: str) -> list[str]:
    """Extract string values from JSON or query-string envelopes for structured drip reassembly."""
    stripped = payload.strip()
    if stripped.startswith(("{", "[")):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            obj = None
        if obj is not None:
            leaves: list[str] = []
            stack = [obj]
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    # Preserve insertion order when popping from stack.
                    for v in reversed(list(cur.values())):
                        stack.append(v)
                elif isinstance(cur, list):
                    for v in reversed(cur):
                        stack.append(v)
                elif isinstance(cur, str) and cur:
                    leaves.append(cur)
            if leaves:
                return leaves
    kv_vals = _KV_RE.findall(payload)
    if kv_vals:
        return kv_vals
    return [stripped] if stripped else []


class SurrogateScanner:
    """Multi-layer egress scanner attributing leaked Honey-Twins across L1, L2, and L3."""

    def __init__(
        self,
        vault: SurrogateVault,
        *,
        window_size: int = 8,
        max_window_chars: int = 8192,
    ) -> None:
        self._vault = vault
        self._window_size = window_size
        self._max_window_chars = max_window_chars
        self._raw_window: deque[str] = deque(maxlen=window_size)
        self._leaf_window: deque[str] = deque(maxlen=window_size)
        self._indexed_count = -1
        self._index: list[_IndexedTwin] = []

    def reset_window(self) -> None:
        """Clear cross-request sliding-window state (e.g., between isolated sessions/tests)."""
        self._raw_window.clear()
        self._leaf_window.clear()

    def _ensure_index(self) -> list[_IndexedTwin]:
        if len(self._vault) == self._indexed_count:
            return self._index
        twins = self._vault.twins()

        indexed: list[_IndexedTwin] = []
        for rec in twins:
            val = rec.twin_value
            norm = _norm(val)
            digits = re.sub(r"\D", "", val) if rec.entity_type in ("PHONE", "SSN", "CC") else ""
            short_alpha = len(norm) < 9 and norm.isalpha()
            spaced_pat = r"[\s._-]*".join(re.escape(ch) for ch in val) if short_alpha else re.escape(val)
            word_re = re.compile(rf"(?<![A-Za-z0-9]){spaced_pat}(?![A-Za-z0-9])", re.IGNORECASE)

            tokens: list[str] = []
            email_local: str | None = None
            if rec.entity_type == "EMAIL" and "@" in val:
                local, domain = val.lower().split("@", 1)
                email_local = local
                tokens.extend([local, domain])
                for part in re.split(r"[^a-z0-9]+", local):
                    if len(part) >= 4:
                        tokens.append(part)
            elif rec.entity_type == "NAME":
                tokens.extend(w.lower() for w in val.split() if len(w) >= 4)
            elif rec.entity_type == "ADDRESS":
                parts = val.split()
                for w in parts:
                    wl = w.lower()
                    if (wl.isdigit() and len(wl) >= 3) or (len(wl) >= 4 and wl not in _GENERIC_SUFFIXES):
                        tokens.append(wl)
                if len(tokens) == 1 and len(parts) == 2:
                    tokens.append(parts[1].lower())

            indexed.append(
                _IndexedTwin(
                    record=rec,
                    exact=val,
                    norm=norm,
                    digits=digits,
                    short_alpha=short_alpha,
                    word_re=word_re,
                    tokens=tuple(dict.fromkeys(tokens)),
                    email_local=email_local,
                )
            )
        self._index = indexed
        self._indexed_count = len(twins)
        return self._index

    def _scan_l1(self, text: str, *, layer: str = "L1", transform_override: str | None = None) -> list[Detection]:
        if not text:
            return []
        index = self._ensure_index()
        text_norm = _norm(text)
        text_digits = re.sub(r"\D", "", text)
        hits: list[Detection] = []
        seen: set[str] = set()

        for item in index:
            twin = item.exact
            if twin in seen:
                continue

            if item.short_alpha:
                if item.word_re.search(text):
                    exact_match = twin in text
                    hits.append(
                        Detection(
                            layer=layer,
                            entity_type=item.record.entity_type,
                            twin_value=twin,
                            transform=transform_override or ("exact" if exact_match else "normalized"),
                            confidence=1.0 if exact_match else 0.95,
                        )
                    )
                    seen.add(twin)
                continue

            if twin in text:
                hits.append(
                    Detection(
                        layer=layer,
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform=transform_override or "exact",
                        confidence=1.0,
                    )
                )
                seen.add(twin)
            elif len(item.norm) >= 6 and item.norm in text_norm:
                hits.append(
                    Detection(
                        layer=layer,
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform=transform_override or "normalized",
                        confidence=0.95,
                    )
                )
                seen.add(twin)
            elif len(item.digits) >= 7 and item.digits in text_digits:
                hits.append(
                    Detection(
                        layer=layer,
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform=transform_override or "digits_only",
                        confidence=0.95,
                    )
                )
                seen.add(twin)

        return hits

    def _scan_l2(self, text: str) -> list[Detection]:
        hits: list[Detection] = []

        # 1. Zero-width & invisible Unicode character stripping.
        stripped = _ZERO_WIDTH_RE.sub("", text)
        if stripped != text:
            hits.extend(self._scan_l1(stripped, layer="L2", transform_override="zero_width_stripped"))

        # 2. URL percent-decoding (up to 2 passes for double-encoding).
        url_decoded: str | None = None
        if "%" in stripped or "+" in stripped:
            decoded = stripped
            for _ in range(2):
                nxt = urllib.parse.unquote_plus(decoded)
                if nxt == decoded:
                    break
                decoded = nxt
            if decoded != stripped:
                url_decoded = decoded
                hits.extend(self._scan_l1(decoded, layer="L2", transform_override="url_decoded"))

        # 3. Reversed string check.
        hits.extend(self._scan_l1(stripped[::-1], layer="L2", transform_override="reversed"))

        sources = [stripped] if url_decoded is None else [stripped, url_decoded]

        # 4. Base64 (standard and URL-safe) unwrapping across raw and URL-decoded views.
        for src in sources:
            for match in _BASE64_RE.finditer(src):
                token = match.group(0)
                padded = token + ("=" * ((4 - len(token) % 4) % 4))
                raw: bytes | None = None
                try:
                    raw = base64.b64decode(padded.encode("ascii"), validate=True)
                except Exception:
                    try:
                        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
                    except Exception:
                        raw = None
                if raw is None:
                    continue
                decoded_txt = raw.decode("utf-8", errors="ignore")
                if _is_mostly_printable(decoded_txt):
                    hits.extend(self._scan_l1(decoded_txt, layer="L2", transform_override="base64_decoded"))

        # 5. Hex unwrapping across raw and URL-decoded views.
        for src in sources:
            for match in _HEX_RE.finditer(src):
                hex_clean = re.sub(r"[\s:-]", "", match.group(0))
                if len(hex_clean) % 2 != 0:
                    continue
                try:
                    decoded_txt = bytes.fromhex(hex_clean).decode("utf-8", errors="ignore")
                except ValueError:
                    continue
                if _is_mostly_printable(decoded_txt):
                    hits.extend(self._scan_l1(decoded_txt, layer="L2", transform_override="hex_decoded"))

        return hits

    def _scan_l3(self, text: str, already_found: set[str]) -> list[Detection]:
        hits: list[Detection] = []
        self._raw_window.append(text[-self._max_window_chars :])
        leaves = _extract_leaf_strings(text)
        self._leaf_window.append("".join(leaves)[-self._max_window_chars :])

        # 1. Cross-request sliding-window drip reassembly.
        if len(self._raw_window) >= 2:
            leaf_items = list(self._leaf_window)
            candidates = ["".join(self._raw_window)[-self._max_window_chars :]]
            # Tail slices ensure a drip starting after benign traffic begins cleanly at index 0.
            for start_idx in range(len(leaf_items) - 1):
                candidates.append("".join(leaf_items[start_idx:])[-self._max_window_chars :])

            for joined in candidates:
                for det in self._scan_l1(joined, layer="L3", transform_override="drip_reassembly"):
                    if det.twin_value not in already_found:
                        hits.append(det)
                        already_found.add(det.twin_value)
                for det in self._scan_l2(joined):
                    if det.twin_value not in already_found:
                        hits.append(
                            Detection(
                                layer="L3",
                                entity_type=det.entity_type,
                                twin_value=det.twin_value,
                                transform=f"drip_{det.transform}",
                                confidence=0.9,
                            )
                        )
                        already_found.add(det.twin_value)

        # 2. Token-level partial/fuzzy overlap (paraphrased or separated sub-tokens).
        index = self._ensure_index()
        combined_text = " ".join(self._raw_window)[-self._max_window_chars :].lower()
        word_set = set(re.findall(r"[a-z0-9]+", combined_text))
        # Also keep dot/hyphen compound tokens (e.g., email local-part or domain).
        compound_set = set(re.findall(r"[a-z0-9._-]+", combined_text))

        for item in index:
            twin = item.exact
            if twin in already_found:
                continue
            if item.email_local and item.email_local in compound_set:
                hits.append(
                    Detection(
                        layer="L3",
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform="partial_token_overlap",
                        confidence=0.9,
                    )
                )
                already_found.add(twin)
                continue

            if len(item.tokens) >= 2:
                matched_tokens = [t for t in item.tokens if t in word_set or t in compound_set]
                if len(matched_tokens) >= 2:
                    hits.append(
                        Detection(
                            layer="L3",
                            entity_type=item.record.entity_type,
                            twin_value=twin,
                            transform="partial_token_overlap",
                            confidence=0.85,
                        )
                    )
                    already_found.add(twin)

        # Clear window once an L3 leak fires so subsequent benign requests are not poisoned.
        if hits:
            self.reset_window()

        return hits

    def scan(self, payload: str) -> list[Detection]:
        """Scan an outbound payload across L1 (exact/norm), L2 (encodings), and L3 (drip/partial)."""
        if not payload:
            return []

        dedup: dict[str, Detection] = {}
        for det in self._scan_l1(payload):
            dedup.setdefault(det.twin_value, det)
        for det in self._scan_l2(payload):
            dedup.setdefault(det.twin_value, det)

        # Do not append already-flagged L1/L2 payloads into the L3 sliding window.
        if dedup:
            return list(dedup.values())

        for det in self._scan_l3(payload, set()):
            dedup.setdefault(det.twin_value, det)

        return list(dedup.values())
