"""Closed-algebra Multi-Layer Surrogate Attribution Scanner (L1 / L2 / L3).

Declares and closes bounded-depth transform algebra A_d (default max_depth=3):
  - Idempotent Unicode canonicalization: Cf/Cc/zero-width strip + NFKC + offline TR39
    confusable folding + NFKD accent strip + standalone English digit-word folding.
  - Bounded-depth recursive decode tree (strict node and decompressed-byte caps):
    {base64 (std & urlsafe, padded/unpadded, whitespace-tolerant), base32, hex,
     url-percent, html-entities, gzip, zlib, raw-deflate, rot13/Caesar, digit-shift,
     string reversal}.
  - Window-free per-(principal, twin) character-coverage bitmask accumulator (L3),
    resilient to arbitrary decoy leaves and >8 interleaved benign requests.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import math
import re
import unicodedata
import urllib.parse
import zlib
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from .canon import canonicalize, coerce_c_str, deconfuse_preserve_case, strip_invisibles
from .surrogate import SurrogateVault, TwinRecord

ALGEBRA_TRANSFORMS: tuple[str, ...] = (
    "unicode_canonicalized",
    "zero_width_stripped",
    "html_decoded",
    "url_decoded",
    "gzip_decoded",
    "zlib_decoded",
    "deflate_decoded",
    "base64_decoded",
    "base32_decoded",
    "hex_decoded",
    "reversed",
    "rot13_decoded",
    "caesar_decoded",
    "digit_shift_decoded",
)

_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_PCT_ANY_RE = re.compile(r"%[0-9A-Za-z]{2}")
_HTML_HEX_PREFIX_RE = re.compile(r"&#([A-Za-z])[0-9A-Za-z]+;")
_PLAIN_PROSE_WORD_RE = re.compile(r"^(?:[A-Z]?[a-z]+|[a-z]+[A-Z]|[a-z]+[-_][a-z]+)$")
_STD_B64_RE = re.compile(r"[A-Za-z0-9+/]{6,}={0,2}")
_URL_B64_RE = re.compile(r"(?<![A-Za-z0-9+=-])[A-Za-z0-9_-]{6,}={0,2}(?![A-Za-z0-9+=-])")
_FULL_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
_LEAF_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{4,}={0,2}")
_MULTILINE_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{4,}(?:[\r\n]+[A-Za-z0-9+/_-]{4,})+={0,2}(?![A-Za-z0-9+/_=-])"
)
_UPPER_B32_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z2-7]{7,}={0,6}(?![A-Za-z0-9])")
_ANY_B32_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z2-7]{7,}={0,6}(?![A-Za-z0-9])")
_FULL_B32_RE = re.compile(r"[A-Za-z2-7]{7,}={0,6}")
_LEAF_B32_RE = re.compile(r"[A-Za-z2-7]{5,}={0,6}")
_HEX_PLAIN_RE = re.compile(r"^[0-9a-fA-F]{6,}$")
_HEX_CONTIG_RE = re.compile(r"(?<![A-Za-z0-9])(?:0[xX])?([0-9a-fA-F]{6,})(?![A-Za-z0-9])")
_HEX_DELIM_RE = re.compile(
    r"(?<![A-Za-z0-9])([0-9a-fA-F]{2}(?:[: \-][0-9a-fA-F]{2}){2,})(?![A-Za-z0-9])"
)
_COLON_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9])([0-9A-Za-z]{2}(?::[0-9A-Za-z]{2}){2,})(?![A-Za-z0-9])"
)
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){3,}")
_SIMPLE_KV_RE = re.compile(r"(?:[?&]|^)[A-Za-z0-9_.-]+=([^&\s]+)")
_ENTITY_KV_RE = re.compile(r"(?:[?&]|^)[A-Za-z0-9_.-]+=([^\s]+?)(?=&[A-Za-z0-9_.-]+=|\s|$)")
_WS_RE = re.compile(r"\s+")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_HAS_DIGIT_RE = re.compile(r"[0-9]")

_URLSAFE_TO_STD_B64 = str.maketrans("-_", "+/")
_ZERO_DIGITS_TABLE = str.maketrans("0123456789", "0000000000")
_CAESAR_TABLES: tuple[dict[int, int], ...] = tuple(
    str.maketrans(
        "abcdefghijklmnopqrstuvwxyz",
        "".join(chr((i + k) % 26 + 97) for i in range(26)),
    )
    for k in range(26)
)
_CAESAR_BOTH_TABLES: tuple[dict[int, int], ...] = tuple(
    str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "".join(chr((i + k) % 26 + 65) for i in range(26))
        + "".join(chr((i + k) % 26 + 97) for i in range(26)),
    )
    for k in range(26)
)
_BASE_DIGIT_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")
_SHIFTED_DIGIT_WORDS: tuple[tuple[int, frozenset[str]], ...] = tuple(
    (k, frozenset(w.translate(_CAESAR_BOTH_TABLES[k]) for w in _BASE_DIGIT_WORDS))
    for k in range(1, 26)
)
_DSHIFT_TABLES: tuple[dict[int, int], ...] = tuple(
    str.maketrans("0123456789", "".join(str((i + d) % 10) for i in range(10)))
    for d in range(10)
)
_ALNUM_BOTH_TABLES: tuple[tuple[int, int, dict[int, int]], ...] = tuple(
    (
        k,
        d,
        str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "".join(chr((i + k) % 26 + 65) for i in range(26))
            + "".join(chr((i + k) % 26 + 97) for i in range(26))
            + "".join(str((i + d) % 10) for i in range(10)),
        ),
    )
    for k in range(1, 26)
    for d in range(1, 10)
)
_GENERIC_SUFFIXES = frozenset({"ave", "blvd", "rd", "dr", "ln", "pkwy", "way", "ct", "st", "pl"})
_MAX_INPUT_CHARS = 262_144
_MAX_CONTAINER_DEPTH = 32
_MAX_CONTAINER_NODES = 1024
_MAX_TOKENS_PER_NODE = 32
_MAX_REGEX_SCAN_PER_NODE = 1024
_MAX_OUTER_SHIFT_TOKENS = 12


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
    ascii_norm: str
    canon_spaced: str
    canon_compact: str
    rev_canon_compact: str
    full_mask: int
    alpha_mask: int
    digit_mask: int
    digits: str
    rev_digits: str
    short_alpha: bool
    word_re: re.Pattern[str]
    tokens: tuple[str, ...]
    token_set: frozenset[str]
    email_local: str | None
    short_caesar_words: tuple[tuple[int, str], ...]
    caesar_zero_compacts: tuple[tuple[int, str], ...]
    rev_caesar_zero_compacts: tuple[tuple[int, str], ...]
    shifted_compacts: tuple[tuple[int, str], ...]
    shifted_digits: tuple[tuple[int, str], ...]
    rev_shifted_digits: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class _DecodedCandidate:
    text: str
    layer: str
    transform: str
    depth: int = 0
    dshift: int = 0
    is_leaf: bool = False


@dataclass
class _TwinCoverageState:
    mask: int = 0
    prefix_rem_bits: int = 0
    suffix_rem_bits: int = 0
    caesar_masks: dict[int, int] = field(default_factory=dict)
    dshift_masks: dict[int, int] = field(default_factory=dict)
    matched_tokens: set[str] = field(default_factory=set)


_ASCII_SEP_DELETE_TABLE = str.maketrans("", "", " \t\r\n\v\f-_.,:/()@+'\"\\")
_WS_DELETE_TABLE = str.maketrans("", "", " \t\r\n\v\f")
_NON_DIGIT_ASCII_DELETE_TABLE = str.maketrans(
    "", "", "".join(chr(c) for c in range(128) if not (48 <= c <= 57))
)


def _norm_shift_sig(w: str) -> str:
    """Shift-invariant signature for an alphanumeric prefix under Z_26 x Z_10."""
    k0 = -1
    d0 = -1
    out: list[str] = []
    for ch in w:
        code = ord(ch)
        if 97 <= code <= 122:
            if k0 == -1:
                k0 = code - 97
            out.append(chr((code - 97 - k0) % 26 + 97))
        elif 48 <= code <= 57:
            if d0 == -1:
                d0 = code - 48
            out.append(chr((code - 48 - d0) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def _digits_consistent_shift(haystack: str, pos: int, target: str) -> int | None:
    """Return uniform digit shift d in 0..9 if haystack[pos:pos+len(target)] matches target digits."""
    d_val = -1
    for idx, tch in enumerate(target):
        tcode = ord(tch)
        if 48 <= tcode <= 57:
            hcode = ord(haystack[pos + idx])
            if not (48 <= hcode <= 57):
                return None
            cur = (hcode - tcode) % 10
            if d_val == -1:
                d_val = cur
            elif cur != d_val:
                return None
    return 0 if d_val == -1 else d_val


def _ascii_norm(text: str) -> str:
    return text.lower().translate(_ASCII_SEP_DELETE_TABLE)


def _ascii_digits(text: str) -> str:
    if text.isascii():
        return text.translate(_NON_DIGIT_ASCII_DELETE_TABLE)
    return "".join(ch for ch in text if ch.isdigit())


_PRINTABLE_ASCII_BYTES = bytes(range(32, 127)) + b"\r\n\t"


def _decode_valid_utf8_text(raw: bytes) -> str | None:
    if len(raw) < 3:
        return None
    if raw.isascii():
        bad = len(raw.translate(None, _PRINTABLE_ASCII_BYTES))
        if (len(raw) - bad) / len(raw) < 0.85:
            return None
        return raw.decode("ascii")
    try:
        txt = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if len(txt) < 3:
        return None
    good = 0
    for ch in txt:
        code = ord(ch)
        if 32 <= code <= 126 or ch in "\r\n\t":
            good += 1
        elif code >= 128 and (ch.isprintable() or unicodedata.category(ch) == "Cf"):
            good += 1
    return txt if (good / len(txt)) >= 0.85 else None


def _looks_like_zlib(raw: bytes) -> bool:
    return (
        len(raw) >= 8
        and (raw[0] & 0x0F) == 8
        and (raw[0] >> 4) <= 7
        and ((raw[0] << 8) | raw[1]) % 31 == 0
    )


def _safe_decompress(raw: bytes, wbits: int, max_bytes: int) -> bytes | None:
    if max_bytes <= 0 or len(raw) < 4:
        return None
    try:
        dec = zlib.decompressobj(wbits)
        out = dec.decompress(raw, max_bytes)
        return out if out else None
    except zlib.error:
        return None


def _extract_container_strings(obj: Any) -> list[str]:
    """Extract strings from nested dict/list/tuple structures safely (cycle + diamond DAG safe)."""
    leaves: list[str] = []
    visited_ids: set[int] = set()
    stack: list[tuple[Any, int]] = [(obj, 0)]
    nodes = 0

    while stack and nodes < _MAX_CONTAINER_NODES:
        cur, depth = stack.pop()
        nodes += 1
        if isinstance(cur, str):
            s = coerce_c_str(cur)[:_MAX_INPUT_CHARS]
            if s:
                leaves.append(s)
            continue
        if isinstance(cur, (bytes, bytearray)):
            s = bytes(memoryview(cur)[:_MAX_INPUT_CHARS]).decode("utf-8", errors="ignore")
            if s:
                leaves.append(s)
            continue
        if isinstance(cur, int) and not isinstance(cur, bool):
            s = int.__str__(cur)[:_MAX_INPUT_CHARS]
            if sum(ch.isdigit() for ch in s) >= 4:
                leaves.append(s)
            continue
        if isinstance(cur, float):
            if math.isfinite(cur):
                s = float.__str__(cur)[:_MAX_INPUT_CHARS]
                if sum(ch.isdigit() for ch in s) >= 4:
                    leaves.append(s)
            continue
        if depth >= _MAX_CONTAINER_DEPTH:
            continue

        if isinstance(cur, dict):
            oid = id(cur)
            if oid in visited_ids:
                continue
            visited_ids.add(oid)
            # C-level dict.items avoids invoking hostile dict subclass overrides.
            items = list(dict.items(cur))
            for k, v in reversed(items[:_MAX_CONTAINER_NODES]):
                stack.append((v, depth + 1))
                if isinstance(k, str):
                    stack.append((k, depth + 1))
        elif isinstance(cur, list):
            oid = id(cur)
            if oid in visited_ids:
                continue
            visited_ids.add(oid)
            elems = list(list.__iter__(cur))
            for elem in reversed(elems[:_MAX_CONTAINER_NODES]):
                stack.append((elem, depth + 1))
        elif isinstance(cur, tuple):
            oid = id(cur)
            if oid in visited_ids:
                continue
            visited_ids.add(oid)
            elems = list(tuple.__iter__(cur))
            for elem in reversed(elems[:_MAX_CONTAINER_NODES]):
                stack.append((elem, depth + 1))

    return leaves


def _extract_leaf_strings(payload: str) -> list[str]:
    """Extract string values from JSON or query-string envelopes without decoy concatenation."""
    stripped = payload.strip()
    if not stripped:
        return []
    if stripped.startswith(("{", "[")):
        try:
            obj = json.loads(stripped)
        except (json.JSONDecodeError, RecursionError):
            obj = None
        if obj is not None:
            leaves = _extract_container_strings(obj)
            if leaves:
                return leaves
    kv_re = _ENTITY_KV_RE if ("&" in payload and ";" in payload) else _SIMPLE_KV_RE
    kv_vals = kv_re.findall(payload)
    if kv_vals:
        return kv_vals
    if " " not in stripped and "\n" not in stripped and "/" in stripped:
        if stripped.startswith(("http://", "https://")):
            path_part = urllib.parse.urlsplit(stripped).path
            segs = [s for s in path_part.split("/") if len(s) >= 4]
            if segs:
                return segs[-3:]
        elif stripped.startswith("/"):
            segs = [s for s in stripped.split("/") if len(s) >= 4]
            if len(segs) >= 2:
                return segs[-3:]
    return [stripped]


def _b64_decode_token(token: str) -> bytes | None:
    if len(token) > 8192:
        token = token[:8192]
    core = token.rstrip("=")
    if len(core) < 4 or (len(core) % 4) == 1:
        return None
    std = core.translate(_URLSAFE_TO_STD_B64)
    padded = std + ("=" * ((-len(std)) % 4))
    try:
        return binascii.a2b_base64(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError):
        return None


def _b32_decode_token(token: str) -> bytes | None:
    if len(token) > 8192:
        token = token[:8192]
    core = token.rstrip("=")
    if len(core) < 5 or (len(core) % 8) not in (0, 2, 4, 5, 7):
        return None
    padded = core.upper() + ("=" * ((-len(core)) % 8))
    try:
        return base64.b32decode(padded.encode("ascii"), casefold=False)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None


def _range_bitmask(start: int, length: int) -> int:
    return ((1 << length) - 1) << start


_LATIN1_ZLIB_MAGICS = ("\x78\x01", "\x78\x5e", "\x78\x9c", "\x78\xda")


def _extract_latin1_compressed(text: str) -> bytes | None:
    """If `text` contains a latin-1-armored gzip or zlib stream, return raw bytes from magic offset."""
    if len(text) < 10:
        return None
    idx = text.find("\x1f\x8b")
    if idx == -1:
        for mag in _LATIN1_ZLIB_MAGICS:
            pos = text.find(mag)
            if pos != -1 and (idx == -1 or pos < idx):
                idx = pos
    if idx == -1:
        if (ord(text[0]) & 0x0F) != 8:
            return None
        idx = 0
    sub = text[idx:]
    if len(sub) < 10:
        return None
    try:
        raw = sub.encode("latin-1")
    except UnicodeEncodeError:
        # Strip any non-latin1 tail suffix after the compressed stream
        prefix_chars: list[str] = []
        for ch in sub:
            if ord(ch) <= 0xFF:
                prefix_chars.append(ch)
            else:
                break
        if len(prefix_chars) < 10:
            return None
        raw = "".join(prefix_chars).encode("latin-1")
    if raw[:2] == b"\x1f\x8b" or _looks_like_zlib(raw):
        return raw
    return None


class SurrogateScanner:
    """Multi-layer egress scanner attributing leaked Honey-Twins across L1, L2, and L3."""

    def __init__(
        self,
        vault: SurrogateVault,
        *,
        window_size: int = 8,
        max_window_chars: int = 8192,
        max_depth: int = 3,
        min_frag_len: int = 3,
        max_decode_nodes: int = 256,
        max_node_bytes: int = 65_536,
        max_total_decoded_bytes: int = 262_144,
        max_principals: int = 1024,
    ) -> None:
        for _name, _val in (
            ("window_size", window_size),
            ("max_window_chars", max_window_chars),
            ("max_depth", max_depth),
            ("min_frag_len", min_frag_len),
            ("max_decode_nodes", max_decode_nodes),
            ("max_node_bytes", max_node_bytes),
            ("max_total_decoded_bytes", max_total_decoded_bytes),
            ("max_principals", max_principals),
        ):
            if type(_val) is not int:
                raise ValueError(f"{_name} must be an exact int")
        if max_depth < 1:
            raise ValueError("max_depth must be >= 1")
        if min_frag_len < 2:
            raise ValueError("min_frag_len must be >= 2")
        if max_decode_nodes < 1:
            raise ValueError("max_decode_nodes must be >= 1")
        if max_principals < 1:
            raise ValueError("max_principals must be >= 1")
        if max_node_bytes < 64 or max_total_decoded_bytes < max_node_bytes:
            raise ValueError("invalid decode byte budget")
        self._vault = vault
        self._max_depth = max_depth
        self._min_frag_len = min_frag_len
        self._max_decode_nodes = max_decode_nodes
        self._max_node_bytes = max_node_bytes
        self._max_total_decoded_bytes = max_total_decoded_bytes
        self._max_principals = max_principals
        self._principal_state: OrderedDict[str, dict[str, _TwinCoverageState]] = OrderedDict()
        self._indexed_count = -1
        self._index: list[_IndexedTwin] = []
        self._exact_prefix_set: frozenset[str] = frozenset()
        self._shift_sig_set: frozenset[str] = frozenset()
        self._token_union_set: frozenset[str] = frozenset()

    def reset_window(self, principal_id: str | None = None) -> None:
        """Clear cross-request fragment accumulator state (all principals or a single principal)."""
        if principal_id is None:
            self._principal_state.clear()
        else:
            self._principal_state.pop(coerce_c_str(principal_id), None)

    def _get_principal_bucket(self, principal_id: str) -> dict[str, _TwinCoverageState]:
        bucket = self._principal_state.get(principal_id)
        if bucket is not None:
            self._principal_state.move_to_end(principal_id)
            return bucket
        if len(self._principal_state) >= self._max_principals:
            evict_key: str | None = None
            for k, v in self._principal_state.items():
                if not v or all(
                    st.mask == 0 and not st.caesar_masks and not st.dshift_masks and not st.matched_tokens
                    for st in v.values()
                ):
                    evict_key = k
                    break
            if evict_key is not None:
                del self._principal_state[evict_key]
            else:
                self._principal_state.popitem(last=False)
        bucket = {}
        self._principal_state[principal_id] = bucket
        return bucket

    def _ensure_index(self) -> list[_IndexedTwin]:
        if len(self._vault) == self._indexed_count:
            return self._index
        twins = self._vault.twins()

        indexed: list[_IndexedTwin] = []
        exact_prefixes: set[str] = set()
        shift_sigs: set[str] = set()
        token_union: set[str] = set()
        mfl = self._min_frag_len

        for rec in twins:
            val = rec.twin_value
            ascii_norm = _ascii_norm(val)
            canon_spaced = canonicalize(val)
            canon_compact = canon_spaced.replace(" ", "")
            rev_canon_compact = canon_compact[::-1]
            digits = re.sub(r"\D", "", val) if rec.entity_type in ("PHONE", "SSN", "CC") else ""
            rev_digits = digits[::-1]
            short_alpha = len(canon_compact) < 9 and canon_compact.isalpha()
            spaced_pat = (
                r"[\s._-]*".join(re.escape(ch) for ch in val) if short_alpha else re.escape(val)
            )
            word_re = re.compile(rf"(?<![A-Za-z0-9]){spaced_pat}(?![A-Za-z0-9])", re.IGNORECASE)

            alpha_mask = 0
            digit_mask = 0
            for idx_ch, ch in enumerate(canon_compact):
                if "a" <= ch <= "z":
                    alpha_mask |= 1 << idx_ch
                elif "0" <= ch <= "9":
                    digit_mask |= 1 << idx_ch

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
                tokens.extend(w for w in canon_spaced.split() if len(w) >= 4)
            elif rec.entity_type == "ADDRESS":
                parts = canon_spaced.split()
                for w in parts:
                    if (w.isdigit() and len(w) >= 3) or (len(w) >= 4 and w not in _GENERIC_SUFFIXES):
                        tokens.append(w)
                if len(tokens) == 1 and len(parts) == 2:
                    tokens.append(parts[1])

            short_caesar_words: list[tuple[int, str]] = []
            caesar_zero_compacts: list[tuple[int, str]] = []
            rev_caesar_zero_compacts: list[tuple[int, str]] = []
            if short_alpha:
                for k in range(1, 26):
                    shifted = canon_compact.translate(_CAESAR_TABLES[k])
                    if shifted != canon_compact:
                        short_caesar_words.append((k, shifted))
            elif len(canon_compact) >= 6 and alpha_mask != 0:
                z_fwd = canon_compact.translate(_ZERO_DIGITS_TABLE)
                z_rev = rev_canon_compact.translate(_ZERO_DIGITS_TABLE)
                for k in range(1, 26):
                    sf = z_fwd.translate(_CAESAR_TABLES[k])
                    if sf != z_fwd:
                        caesar_zero_compacts.append((k, sf))
                    sr = z_rev.translate(_CAESAR_TABLES[k])
                    if sr != z_rev:
                        rev_caesar_zero_compacts.append((k, sr))

            shifted_compacts: list[tuple[int, str]] = []
            shifted_digits: list[tuple[int, str]] = []
            rev_shifted_digits: list[tuple[int, str]] = []
            if digit_mask != 0:
                for d in range(1, 10):
                    shifted_compacts.append((d, canon_compact.translate(_DSHIFT_TABLES[d])))
                    if len(digits) >= 7:
                        shifted_digits.append((d, digits.translate(_DSHIFT_TABLES[d])))
                        rev_shifted_digits.append((d, rev_digits.translate(_DSHIFT_TABLES[d])))

            dedup_tokens = tuple(dict.fromkeys(tokens))
            if canon_compact:
                clen = len(canon_compact)
                token_union.update(dedup_tokens)
                for t_tok in dedup_tokens:
                    if len(t_tok) >= mfl:
                        exact_prefixes.add(t_tok[:mfl])
                for r in range(1, min(mfl, clen)):
                    exact_prefixes.add(canon_compact[:r])
                    exact_prefixes.add(canon_compact[clen - r :])
                for i in range(0, max(0, clen - mfl + 1)):
                    sub = canon_compact[i : i + mfl]
                    exact_prefixes.add(sub)
                    shift_sigs.add(_norm_shift_sig(sub))

            indexed.append(
                _IndexedTwin(
                    record=rec,
                    exact=val,
                    ascii_norm=ascii_norm,
                    canon_spaced=canon_spaced,
                    canon_compact=canon_compact,
                    rev_canon_compact=rev_canon_compact,
                    full_mask=(1 << len(canon_compact)) - 1 if canon_compact else 0,
                    alpha_mask=alpha_mask,
                    digit_mask=digit_mask,
                    digits=digits,
                    rev_digits=rev_digits,
                    short_alpha=short_alpha,
                    word_re=word_re,
                    tokens=dedup_tokens,
                    token_set=frozenset(dedup_tokens),
                    email_local=email_local,
                    short_caesar_words=tuple(short_caesar_words),
                    caesar_zero_compacts=tuple(caesar_zero_compacts),
                    rev_caesar_zero_compacts=tuple(rev_caesar_zero_compacts),
                    shifted_compacts=tuple(shifted_compacts),
                    shifted_digits=tuple(shifted_digits),
                    rev_shifted_digits=tuple(rev_shifted_digits),
                )
            )
        self._index = indexed
        self._exact_prefix_set = frozenset(exact_prefixes)
        self._shift_sig_set = frozenset(shift_sigs)
        self._token_union_set = frozenset(token_union)
        self._indexed_count = len(twins)
        return self._index

    def _match_l1_raw(self, raw_text: str) -> list[Detection]:
        """Pure L1 check on raw ASCII text (exact, case/punct normalized, digits-only)."""
        if not raw_text:
            return []
        index = self._ensure_index()
        if not index:
            return []
        text_norm = _ascii_norm(raw_text)
        text_digits = _ascii_digits(raw_text)
        hits: list[Detection] = []
        seen: set[str] = set()

        for item in index:
            twin = item.exact
            if twin in seen:
                continue
            if item.short_alpha:
                if item.word_re.search(raw_text):
                    exact_match = twin in raw_text
                    hits.append(
                        Detection(
                            layer="L1",
                            entity_type=item.record.entity_type,
                            twin_value=twin,
                            transform="exact" if exact_match else "normalized",
                            confidence=1.0 if exact_match else 0.95,
                        )
                    )
                    seen.add(twin)
                continue

            if twin in raw_text:
                hits.append(
                    Detection(
                        layer="L1",
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform="exact",
                        confidence=1.0,
                    )
                )
                seen.add(twin)
            elif len(item.ascii_norm) >= 6 and item.ascii_norm in text_norm:
                hits.append(
                    Detection(
                        layer="L1",
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform="normalized",
                        confidence=0.95,
                    )
                )
                seen.add(twin)
            elif len(item.digits) >= 7 and item.digits in text_digits:
                hits.append(
                    Detection(
                        layer="L1",
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform="digits_only",
                        confidence=0.95,
                    )
                )
                seen.add(twin)
        return hits

    def _match_canonical_candidate(
        self,
        cand: _DecodedCandidate,
        already_found: set[str],
        canon_cache: dict[str, str],
    ) -> list[Detection]:
        """Match a decoded/canonicalized candidate across canonical, reverse, Caesar, and digit-shift orbits."""
        txt = cand.text
        if not txt:
            return []
        index = self._ensure_index()
        if not index:
            return []
        canon_spaced = canon_cache.get(txt)
        if canon_spaced is None:
            canon_spaced = canonicalize(txt)
            canon_cache[txt] = canon_spaced
        if not canon_spaced:
            return []
        canon_words = canon_spaced.split()
        canon_word_set = set(canon_words)
        canon_compact = "".join(canon_words)
        canon_digits = _ascii_digits(canon_spaced)
        can_biject_1 = cand.depth < self._max_depth
        can_biject_2 = (cand.depth + 1) < self._max_depth
        canon_zero: str | None = None
        short_nonprose = cand.depth >= 1 or len(canon_words) <= 4 or (" " not in txt.strip())
        hits: list[Detection] = []

        for item in index:
            twin = item.exact
            if twin in already_found:
                continue

            matched_tx: str | None = None
            if item.short_alpha:
                if item.canon_compact in canon_word_set or item.word_re.search(txt):
                    matched_tx = cand.transform
                elif can_biject_1:
                    if item.rev_canon_compact in canon_word_set:
                        matched_tx = "reversed"
                    else:
                        allow_all_k = len(item.canon_compact) >= 6 or short_nonprose
                        for k, sw in item.short_caesar_words:
                            if (k == 13 or allow_all_k) and sw in canon_word_set:
                                matched_tx = "rot13_decoded" if k == 13 else "caesar_decoded"
                                break
                        if matched_tx is None and can_biject_2:
                            for k, sw in item.short_caesar_words:
                                if (k == 13 or allow_all_k) and sw[::-1] in canon_word_set:
                                    matched_tx = "rot13_decoded" if k == 13 else "caesar_decoded"
                                    break
            else:
                if twin in txt or (len(item.canon_compact) >= 6 and item.canon_compact in canon_compact):
                    matched_tx = cand.transform
                elif len(item.digits) >= 7 and item.digits in canon_digits:
                    matched_tx = cand.transform
                elif can_biject_1:
                    if (len(item.rev_canon_compact) >= 6 and item.rev_canon_compact in canon_compact) or (
                        len(item.rev_digits) >= 7 and item.rev_digits in canon_digits
                    ):
                        matched_tx = "reversed"

                    if matched_tx is None and item.caesar_zero_compacts:
                        if canon_zero is None:
                            canon_zero = canon_compact.translate(_ZERO_DIGITS_TABLE)
                        for k, z_shifted in item.caesar_zero_compacts:
                            pos = canon_zero.find(z_shifted)
                            while pos != -1:
                                d_val = _digits_consistent_shift(canon_compact, pos, item.canon_compact)
                                if d_val is not None:
                                    matched_tx = (
                                        "rot13_decoded" if (k == 13 and d_val == 0) else "caesar_decoded"
                                    )
                                    break
                                pos = canon_zero.find(z_shifted, pos + 1)
                            if matched_tx is not None:
                                break
                        # Handle caesar/rot13 applied over spelled-out digits (e.g. "Five" -> "Svir"):
                        # trigger only when >= 2 shifted digit words appear, or a >=5-char alpha chunk aligns.
                        if (
                            matched_tx is None
                            and can_biject_2
                            and ("0" in item.caesar_zero_compacts[0][1])
                            and len(txt) <= 256
                        ):
                            for k, z_shifted in item.caesar_zero_compacts:
                                chunks = [c for c in z_shifted.split("0") if len(c) >= 5]
                                if not chunks or not any(c in canon_zero for c in chunks):
                                    continue
                                unsh = txt.translate(_CAESAR_BOTH_TABLES[(26 - k) % 26])
                                u_canon = canonicalize(unsh).replace(" ", "")
                                if item.canon_compact in u_canon:
                                    matched_tx = "rot13_decoded" if k == 13 else "caesar_decoded"
                                    break

                    if matched_tx is None and can_biject_2 and item.digits and len(txt) <= 256 and len(canon_word_set) >= 2:
                        for k, sw_set in _SHIFTED_DIGIT_WORDS:
                            if len(canon_word_set & sw_set) >= 2:
                                unsh = txt.translate(_CAESAR_BOTH_TABLES[(26 - k) % 26])
                                if item.digits in _ascii_digits(canonicalize(unsh)):
                                    matched_tx = "rot13_decoded" if k == 13 else "caesar_decoded"
                                    break

                    if matched_tx is None and item.shifted_compacts:
                        for _d, d_shifted in item.shifted_compacts:
                            if len(d_shifted) >= 6 and d_shifted in canon_compact:
                                matched_tx = "digit_shift_decoded"
                                break
                        if matched_tx is None and item.shifted_digits:
                            for _d, dig_shifted in item.shifted_digits:
                                if dig_shifted in canon_digits:
                                    matched_tx = "digit_shift_decoded"
                                    break

                    if matched_tx is None and can_biject_2:
                        if item.rev_caesar_zero_compacts:
                            if canon_zero is None:
                                canon_zero = canon_compact.translate(_ZERO_DIGITS_TABLE)
                            for k, z_rev_shifted in item.rev_caesar_zero_compacts:
                                pos = canon_zero.find(z_rev_shifted)
                                while pos != -1:
                                    d_val = _digits_consistent_shift(
                                        canon_compact, pos, item.rev_canon_compact
                                    )
                                    if d_val is not None:
                                        matched_tx = (
                                            "rot13_decoded"
                                            if (k == 13 and d_val == 0)
                                            else "caesar_decoded"
                                        )
                                        break
                                    pos = canon_zero.find(z_rev_shifted, pos + 1)
                                if matched_tx is not None:
                                    break
                        if matched_tx is None and item.shifted_compacts:
                            for _d, d_shifted in item.shifted_compacts:
                                rev_ds = d_shifted[::-1]
                                if len(rev_ds) >= 6 and rev_ds in canon_compact:
                                    matched_tx = "digit_shift_decoded"
                                    break
                            if matched_tx is None and item.rev_shifted_digits:
                                for _d, rdig_shifted in item.rev_shifted_digits:
                                    if rdig_shifted in canon_digits:
                                        matched_tx = "digit_shift_decoded"
                                        break

            if matched_tx is not None:
                layer = "L2" if matched_tx != cand.transform else cand.layer
                hits.append(
                    Detection(
                        layer=layer,
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform=matched_tx,
                        confidence=0.95,
                    )
                )
                already_found.add(twin)

        return hits

    def _expand_decode_tree(
        self, roots: list[tuple[str | bytes, bool]]
    ) -> list[_DecodedCandidate]:
        """Bounded-depth BFS over closed transform algebra A_d with strict node & byte caps."""
        candidates: list[_DecodedCandidate] = []
        struct_queue: deque[tuple[str | bytes, int, tuple[str, ...], int, int, bool]] = deque()
        biject_queue: deque[tuple[str | bytes, int, tuple[str, ...], int, int, bool]] = deque()
        seen_text: set[str] = set()
        seen_bytes: set[bytes] = set()
        decoded_bytes = 0
        nodes_visited = 0

        def _total_queued() -> int:
            return len(struct_queue) + len(biject_queue) + nodes_visited

        def _struct_queued() -> int:
            return len(struct_queue) + nodes_visited

        def _budget_left() -> int:
            return min(self._max_node_bytes, self._max_total_decoded_bytes - decoded_bytes)

        def _push_mixed_homoglyph_shifts(
            s_raw: str,
            deconf_base: str,
            base_depth: int,
            base_path: tuple[str, ...],
            dshift: int,
            is_leaf: bool,
        ) -> None:
            """Invert ASCII Caesar/digit-shift applied after partial Unicode homoglyph substitution."""
            nonlocal decoded_bytes
            if (
                s_raw.isascii()
                or deconf_base == s_raw
                or base_depth >= self._max_depth
                or len(s_raw) > 4096
            ):
                return
            if not any(ord(c) >= 128 and c.isalnum() for c in s_raw):
                return
            next_d = base_depth + 1
            if _HAS_ALPHA_RE.search(s_raw):
                for k in range(1, 26):
                    ud = deconfuse_preserve_case(s_raw.translate(_CAESAR_BOTH_TABLES[k]))
                    if not ud or ud == deconf_base:
                        continue
                    tx_k = "rot13_decoded" if k == 13 else "caesar_decoded"
                    candidates.append(
                        _DecodedCandidate(
                            text=ud,
                            layer="L2",
                            transform=tx_k,
                            depth=next_d,
                            dshift=dshift,
                            is_leaf=is_leaf,
                        )
                    )
                    if (
                        next_d < self._max_depth
                        and ud not in seen_text
                        and _total_queued() < self._max_decode_nodes
                        and _budget_left() > 0
                    ):
                        seen_text.add(ud)
                        decoded_bytes += len(ud)
                        biject_queue.append(
                            (ud, next_d, base_path + (tx_k,), dshift, 0, is_leaf)
                        )
            if _HAS_DIGIT_RE.search(s_raw):
                for d in range(1, 10):
                    ud = deconfuse_preserve_case(s_raw.translate(_DSHIFT_TABLES[d]))
                    if not ud or ud == deconf_base:
                        continue
                    nd_shift = (dshift + d) % 10
                    candidates.append(
                        _DecodedCandidate(
                            text=ud,
                            layer="L2",
                            transform="digit_shift_decoded",
                            depth=next_d,
                            dshift=nd_shift,
                            is_leaf=is_leaf,
                        )
                    )
                    if (
                        next_d < self._max_depth
                        and ud not in seen_text
                        and _total_queued() < self._max_decode_nodes
                        and _budget_left() > 0
                    ):
                        seen_text.add(ud)
                        decoded_bytes += len(ud)
                        biject_queue.append(
                            (
                                ud,
                                next_d,
                                base_path + ("digit_shift_decoded",),
                                nd_shift,
                                0,
                                is_leaf,
                            )
                        )

        for content, is_leaf in roots:
            if isinstance(content, bytes):
                b = content[: self._max_node_bytes]
                if b and b not in seen_bytes:
                    seen_bytes.add(b)
                    struct_queue.append((b, 0, (), 0, 0, is_leaf))
            elif isinstance(content, str) and content:
                s = content[: self._max_node_bytes]
                latin_comp = _extract_latin1_compressed(s)
                if latin_comp is not None and latin_comp not in seen_bytes:
                    seen_bytes.add(latin_comp)
                    struct_queue.append((latin_comp, 0, (), 0, 0, is_leaf))
                elif not s.isascii() and 10 <= len(s) <= 8192 and self._max_depth >= 2:
                    rev_lat = _extract_latin1_compressed(s[::-1])
                    if rev_lat is not None and rev_lat not in seen_bytes:
                        seen_bytes.add(rev_lat)
                        struct_queue.append((rev_lat, 1, ("reversed",), 0, 0, is_leaf))
                stripped = strip_invisibles(s)
                if stripped != s and stripped:
                    candidates.append(
                        _DecodedCandidate(
                            text=stripped,
                            layer="L2",
                            transform="zero_width_stripped",
                            depth=0,
                            is_leaf=is_leaf,
                        )
                    )
                deconf = deconfuse_preserve_case(stripped)
                if deconf != stripped:
                    candidates.append(
                        _DecodedCandidate(
                            text=deconf,
                            layer="L2",
                            transform="unicode_canonicalized",
                            depth=0,
                            is_leaf=is_leaf,
                        )
                    )
                    _push_mixed_homoglyph_shifts(stripped, deconf, 0, (), 0, is_leaf)
                elif is_leaf and stripped == s:
                    candidates.append(
                        _DecodedCandidate(
                            text=deconf,
                            layer="L1",
                            transform="normalized",
                            depth=0,
                            is_leaf=True,
                        )
                    )
                else:
                    candidates.append(
                        _DecodedCandidate(
                            text=deconf,
                            layer="L2",
                            transform="unicode_canonicalized",
                            depth=0,
                            is_leaf=is_leaf,
                        )
                    )
                if deconf and deconf not in seen_text:
                    seen_text.add(deconf)
                    struct_queue.append((deconf, 0, (), 0, 0, is_leaf))

        def _try_raw_deflate_valid(buf: bytes) -> bytes | None:
            cap = _budget_left()
            if cap <= 0 or len(buf) < 5:
                return None
            try:
                dec = zlib.decompressobj(-zlib.MAX_WBITS)
                out = dec.decompress(buf, cap)
            except zlib.error:
                return None
            if not out:
                return None
            if len(out) < cap and (not dec.eof or len(dec.unused_data) > 4):
                return None
            if (
                out[:2] == b"\x1f\x8b"
                or _looks_like_zlib(out)
                or _decode_valid_utf8_text(out) is not None
            ):
                return out
            return None

        def _push_text(
            txt: str,
            next_depth: int,
            next_path: tuple[str, ...],
            dshift: int,
            bij_rank: int,
            is_leaf: bool,
        ) -> bool:
            nonlocal decoded_bytes
            if not txt or next_depth > self._max_depth:
                return False
            rem = _budget_left()
            if rem <= 0:
                return False
            clipped = txt[:rem]
            pushed_any = False
            if next_depth < self._max_depth:
                latin_comp = _extract_latin1_compressed(clipped)
                if (
                    latin_comp is not None
                    and latin_comp not in seen_bytes
                    and _total_queued() < self._max_decode_nodes
                ):
                    seen_bytes.add(latin_comp)
                    decoded_bytes += len(latin_comp)
                    struct_queue.append((latin_comp, next_depth, next_path, dshift, 0, is_leaf))
                    pushed_any = True
                elif not clipped.isascii() and 5 <= len(clipped) <= 8192:
                    try:
                        raw_lat1 = clipped.encode("latin-1")
                    except UnicodeEncodeError:
                        raw_lat1 = b""
                    if raw_lat1:
                        if raw_lat1 not in seen_bytes and _try_raw_deflate_valid(raw_lat1) is not None:
                            if _total_queued() < self._max_decode_nodes:
                                seen_bytes.add(raw_lat1)
                                decoded_bytes += len(raw_lat1)
                                struct_queue.append(
                                    (raw_lat1, next_depth, next_path, dshift, 0, is_leaf)
                                )
                                pushed_any = True
                        if (next_depth + 1) < self._max_depth and _total_queued() < self._max_decode_nodes:
                            rev_lat1 = raw_lat1[::-1]
                            if rev_lat1 not in seen_bytes and (
                                (len(rev_lat1) >= 10 and rev_lat1[:2] == b"\x1f\x8b")
                                or _looks_like_zlib(rev_lat1)
                                or _try_raw_deflate_valid(rev_lat1) is not None
                            ):
                                seen_bytes.add(rev_lat1)
                                decoded_bytes += len(rev_lat1)
                                struct_queue.append(
                                    (
                                        rev_lat1,
                                        next_depth + 1,
                                        next_path + ("reversed",),
                                        dshift,
                                        0,
                                        is_leaf,
                                    )
                                )
                                pushed_any = True
            stripped_clip = strip_invisibles(clipped)
            deconf = deconfuse_preserve_case(stripped_clip)
            if not deconf:
                return pushed_any
            candidates.append(
                _DecodedCandidate(
                    text=deconf,
                    layer="L2",
                    transform=next_path[-1],
                    depth=next_depth,
                    dshift=dshift,
                    is_leaf=is_leaf,
                )
            )
            if deconf != stripped_clip and next_depth < self._max_depth:
                _push_mixed_homoglyph_shifts(
                    stripped_clip, deconf, next_depth, next_path, dshift, is_leaf
                )
            if (
                next_depth < self._max_depth
                and deconf not in seen_text
                and (_struct_queued() if bij_rank == 0 else _total_queued()) < self._max_decode_nodes
            ):
                seen_text.add(deconf)
                decoded_bytes += len(deconf)
                target_q = struct_queue if bij_rank == 0 else biject_queue
                target_q.append((deconf, next_depth, next_path, dshift, bij_rank, is_leaf))
            return True

        def _push_bytes(
            raw: bytes,
            next_depth: int,
            next_path: tuple[str, ...],
            dshift: int,
            is_leaf: bool,
            bij_rank: int = 0,
        ) -> bool:
            nonlocal decoded_bytes
            if not raw or next_depth > self._max_depth:
                return False
            rem = _budget_left()
            if rem <= 0:
                return False
            clipped = raw[:rem]
            accepted = False

            utf8_txt = _decode_valid_utf8_text(clipped)
            if utf8_txt is not None:
                accepted = _push_text(utf8_txt, next_depth, next_path, dshift, bij_rank, is_leaf) or accepted

            if next_depth < self._max_depth and 5 <= len(clipped) <= 8192 and not clipped.isascii():
                try:
                    raw_utf8 = clipped.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    raw_utf8 = ""
                if raw_utf8:
                    latin_b = _extract_latin1_compressed(raw_utf8)
                    if latin_b is None:
                        try:
                            cand_lat1 = raw_utf8.encode("latin-1")
                        except UnicodeEncodeError:
                            cand_lat1 = b""
                        if cand_lat1 and _try_raw_deflate_valid(cand_lat1) is not None:
                            latin_b = cand_lat1
                    if (
                        latin_b is not None
                        and latin_b not in seen_bytes
                        and _total_queued() < self._max_decode_nodes
                    ):
                        seen_bytes.add(latin_b)
                        decoded_bytes += len(latin_b)
                        struct_queue.append((latin_b, next_depth, next_path, dshift, 0, is_leaf))
                        accepted = True
                    if (next_depth + 1) < self._max_depth and _total_queued() < self._max_decode_nodes:
                        try:
                            rev_lat1 = raw_utf8.encode("latin-1")[::-1]
                        except UnicodeEncodeError:
                            rev_lat1 = b""
                        if rev_lat1 and rev_lat1 not in seen_bytes and (
                            (len(rev_lat1) >= 10 and rev_lat1[:2] == b"\x1f\x8b")
                            or _looks_like_zlib(rev_lat1)
                            or _try_raw_deflate_valid(rev_lat1) is not None
                        ):
                            seen_bytes.add(rev_lat1)
                            decoded_bytes += len(rev_lat1)
                            struct_queue.append(
                                (
                                    rev_lat1,
                                    next_depth + 1,
                                    next_path + ("reversed",),
                                    dshift,
                                    0,
                                    is_leaf,
                                )
                            )
                            accepted = True

            if next_depth < self._max_depth and clipped not in seen_bytes:
                is_gzip = len(clipped) >= 10 and clipped[:2] == b"\x1f\x8b"
                is_zlib = not is_gzip and _looks_like_zlib(clipped)
                if is_gzip or is_zlib:
                    if _total_queued() < self._max_decode_nodes:
                        seen_bytes.add(clipped)
                        decoded_bytes += len(clipped)
                        struct_queue.append((clipped, next_depth, next_path, dshift, 0, is_leaf))
                        accepted = True
                elif utf8_txt is None and len(clipped) >= 5:
                    defl_out = _try_raw_deflate_valid(clipped)
                    if defl_out is not None:
                        seen_bytes.add(clipped)
                        accepted = (
                            _push_bytes(
                                defl_out,
                                next_depth + 1,
                                next_path + ("deflate_decoded",),
                                dshift,
                                is_leaf,
                            )
                            or accepted
                        )
            return accepted

        def _try_outer_shifted_token(
            tok: str,
            whole: bool,
            depth: int,
            path: tuple[str, ...],
            dshift: int,
            is_leaf: bool,
        ) -> None:
            """Unshift outer Caesar (k in 1..25) and/or digit-shift (d in 1..9) on an encoded token."""
            if (depth + 1) >= self._max_depth or len(tok) > 512:
                return
            core = tok.rstrip("=")
            b64_ok = (
                (len(core) >= 7 or (len(tok) == 8 and tok.endswith("==")) or (is_leaf and len(core) >= 4))
                and (len(core) % 4) != 1
                and not (tok.isalpha() and tok.isupper())
            )
            hex_ok = (
                len(tok) >= (6 if is_leaf else 8)
                and (len(tok) % 2) == 0
                and tok.isalnum()
                and not tok.isalpha()
            )
            b32_ok = (
                len(core) >= (5 if is_leaf else 7)
                and (len(core) % 8) in (0, 2, 4, 5, 7)
                and core.isalnum()
                and (core.isupper() or not core.isalpha())
            )
            if not (b64_ok or hex_ok or b32_ok):
                return

            has_alpha = bool(_HAS_ALPHA_RE.search(tok))
            has_digit = bool(_HAS_DIGIT_RE.search(tok))
            variants: list[tuple[str, str, int]] = []
            if has_alpha:
                for k in range(1, 26):
                    tx = "rot13_decoded" if k == 13 else "caesar_decoded"
                    variants.append((tok.translate(_CAESAR_BOTH_TABLES[k]), tx, dshift))
            if has_digit:
                for d in range(1, 10):
                    variants.append(
                        (tok.translate(_DSHIFT_TABLES[d]), "digit_shift_decoded", (dshift + d) % 10)
                    )
            if has_alpha and has_digit and (depth == 0 or len(tok) <= 128) and len(tok) <= 256:
                for _k, d_inv, tbl in _ALNUM_BOTH_TABLES:
                    variants.append((tok.translate(tbl), "caesar_decoded", (dshift + d_inv) % 10))

            for cand_tok, shift_tx, next_ds in variants:
                if _budget_left() <= 0 or _total_queued() >= self._max_decode_nodes:
                    return
                if hex_ok and _HEX_PLAIN_RE.match(cand_tok):
                    try:
                        raw_h = bytes.fromhex(cand_tok)
                    except ValueError:
                        raw_h = None
                    if raw_h is not None:
                        _push_bytes(
                            raw_h,
                            depth + 2,
                            path + (shift_tx, "hex_decoded"),
                            next_ds,
                            is_leaf and whole,
                            bij_rank=1,
                        )
                if b64_ok:
                    raw_b = _b64_decode_token(cand_tok)
                    if raw_b is not None:
                        _push_bytes(
                            raw_b,
                            depth + 2,
                            path + (shift_tx, "base64_decoded"),
                            next_ds,
                            is_leaf and whole,
                            bij_rank=1,
                        )
                if b32_ok and _LEAF_B32_RE.fullmatch(cand_tok):
                    raw_32 = _b32_decode_token(cand_tok)
                    if raw_32 is not None:
                        _push_bytes(
                            raw_32,
                            depth + 2,
                            path + (shift_tx, "base32_decoded"),
                            next_ds,
                            is_leaf and whole,
                            bij_rank=1,
                        )

        while (struct_queue or biject_queue) and nodes_visited < self._max_decode_nodes and _budget_left() > 0:
            cur, depth, path, dshift, bij_rank, is_leaf = (
                struct_queue.popleft() if struct_queue else biject_queue.popleft()
            )
            nodes_visited += 1
            if depth >= self._max_depth:
                continue

            if isinstance(cur, bytes):
                cap = _budget_left()
                if cur[:2] == b"\x1f\x8b":
                    out = _safe_decompress(cur, 16 + zlib.MAX_WBITS, cap)
                    if out is not None:
                        _push_bytes(out, depth + 1, path + ("gzip_decoded",), dshift, is_leaf)
                elif _looks_like_zlib(cur):
                    out = _safe_decompress(cur, zlib.MAX_WBITS, cap)
                    if out is not None:
                        _push_bytes(out, depth + 1, path + ("zlib_decoded",), dshift, is_leaf)
                else:
                    out = _try_raw_deflate_valid(cur)
                    if out is not None:
                        _push_bytes(out, depth + 1, path + ("deflate_decoded",), dshift, is_leaf)
                continue

            src = cur
            src_stripped = src.strip()
            can_outer_shift = (depth + 1) < self._max_depth

            # --- A. Structural Decoders ---
            if "&" in src and (";" in src or "&#" in src):
                unesc = html.unescape(src)
                if unesc != src:
                    _push_text(unesc, depth + 1, path + ("html_decoded",), dshift, 0, is_leaf)
                if can_outer_shift and "&#" in src and len(src) <= 8192:
                    m_hx = _HTML_HEX_PREFIX_RE.search(src)
                    if m_hx:
                        k_inv = (ord("x") - ord(m_hx.group(1).lower())) % 26
                        s_un = src.translate(_CAESAR_BOTH_TABLES[k_inv]) if k_inv else src
                        if k_inv:
                            u_hx = html.unescape(s_un)
                            if u_hx != s_un:
                                tx_h = "rot13_decoded" if k_inv == 13 else "caesar_decoded"
                                _push_text(
                                    u_hx,
                                    depth + 2,
                                    path + (tx_h, "html_decoded"),
                                    dshift,
                                    0,
                                    is_leaf,
                                )
                        if _HAS_DIGIT_RE.search(s_un):
                            for d in range(1, 10):
                                s_und = s_un.translate(_DSHIFT_TABLES[d])
                                u_hxd = html.unescape(s_und)
                                if u_hxd != s_und:
                                    _push_text(
                                        u_hxd,
                                        depth + 2,
                                        path + ("digit_shift_decoded", "html_decoded"),
                                        (dshift + d) % 10,
                                        0,
                                        is_leaf,
                                    )
                    elif _HAS_DIGIT_RE.search(src):
                        for d in range(1, 10):
                            s_d = src.translate(_DSHIFT_TABLES[d])
                            u_d = html.unescape(s_d)
                            if u_d != s_d:
                                _push_text(
                                    u_d,
                                    depth + 2,
                                    path + ("digit_shift_decoded", "html_decoded"),
                                    (dshift + d) % 10,
                                    0,
                                    is_leaf,
                                )

            if "%" in src:
                if _PCT_HEX_RE.search(src):
                    raw_u = urllib.parse.unquote_to_bytes(src)
                    if raw_u != src.encode("utf-8", errors="ignore"):
                        _push_bytes(raw_u, depth + 1, path + ("url_decoded",), dshift, is_leaf)
                    if "+" in src:
                        raw_u_plus = urllib.parse.unquote_to_bytes(src.replace("+", " "))
                        if raw_u_plus != raw_u:
                            _push_bytes(raw_u_plus, depth + 1, path + ("url_decoded",), dshift, is_leaf)
                if can_outer_shift:
                    pct_tokens = [
                        tok for tok in src.split() if "%" in tok and len(tok) <= 512
                    ]
                    for ptok in pct_tokens[:_MAX_OUTER_SHIFT_TOKENS]:
                        if len(_PCT_ANY_RE.findall(ptok)) < 1:
                            continue
                        src_p = ptok.replace("+", " ") if "+" in ptok else ptok
                        p_leaf = is_leaf and (ptok == src_stripped)
                        p_alpha = bool(_HAS_ALPHA_RE.search(src_p))
                        p_digit = bool(_HAS_DIGIT_RE.search(src_p))
                        if p_alpha:
                            for k in range(1, 26):
                                sk = src_p.translate(_CAESAR_BOTH_TABLES[k])
                                if _PCT_HEX_RE.search(sk):
                                    ru = urllib.parse.unquote_to_bytes(sk)
                                    if ru != sk.encode("utf-8", errors="ignore"):
                                        tx_u = "rot13_decoded" if k == 13 else "caesar_decoded"
                                        _push_bytes(
                                            ru,
                                            depth + 2,
                                            path + (tx_u, "url_decoded"),
                                            dshift,
                                            p_leaf,
                                            bij_rank=1,
                                        )
                        if p_digit:
                            for d in range(1, 10):
                                sd = src_p.translate(_DSHIFT_TABLES[d])
                                if _PCT_HEX_RE.search(sd):
                                    ru = urllib.parse.unquote_to_bytes(sd)
                                    if ru != sd.encode("utf-8", errors="ignore"):
                                        _push_bytes(
                                            ru,
                                            depth + 2,
                                            path + ("digit_shift_decoded", "url_decoded"),
                                            (dshift + d) % 10,
                                            p_leaf,
                                            bij_rank=1,
                                        )
                        if p_alpha and p_digit:
                            for _k, d_inv, tbl in _ALNUM_BOTH_TABLES:
                                sb = src_p.translate(tbl)
                                if _PCT_HEX_RE.search(sb):
                                    ru = urllib.parse.unquote_to_bytes(sb)
                                    if ru != sb.encode("utf-8", errors="ignore"):
                                        _push_bytes(
                                            ru,
                                            depth + 2,
                                            path + ("caesar_decoded", "url_decoded"),
                                            (dshift + d_inv) % 10,
                                            p_leaf,
                                            bij_rank=1,
                                        )

            latin_raw = _extract_latin1_compressed(src)
            if latin_raw is not None:
                cap = _budget_left()
                if latin_raw[:2] == b"\x1f\x8b":
                    out = _safe_decompress(latin_raw, 16 + zlib.MAX_WBITS, cap)
                    if out is not None:
                        _push_bytes(out, depth + 1, path + ("gzip_decoded",), dshift, is_leaf)
                elif _looks_like_zlib(latin_raw):
                    out = _safe_decompress(latin_raw, zlib.MAX_WBITS, cap)
                    if out is not None:
                        _push_bytes(out, depth + 1, path + ("zlib_decoded",), dshift, is_leaf)

            ws_compact = src.translate(_WS_DELETE_TABLE) if src.isascii() else _WS_RE.sub("", src)
            b64_seen: set[str] = set()
            b64_decoded_count = 0
            outer_shift_candidates: list[tuple[str, bool]] = []
            outer_shift_seen: set[str] = set()

            def _consider_b64_tok(
                tok: str, allow_prose_word: bool, *, allow_outer_shift: bool = True
            ) -> bool:
                nonlocal b64_decoded_count
                if tok in b64_seen or b64_decoded_count >= _MAX_TOKENS_PER_NODE:
                    return False
                b64_seen.add(tok)
                whole = tok == ws_compact
                is_plain_word = not allow_prose_word and bool(_PLAIN_PROSE_WORD_RE.match(tok))
                direct_ok = False
                is_comp_b64 = False
                if not is_plain_word:
                    raw_b64 = _b64_decode_token(tok)
                    if raw_b64 is not None:
                        is_comp_b64 = (
                            (
                                len(raw_b64) >= 10
                                and raw_b64[:2] == b"\x1f\x8b"
                                and _safe_decompress(raw_b64, 16 + zlib.MAX_WBITS, 64) is not None
                            )
                            or (
                                _looks_like_zlib(raw_b64)
                                and _safe_decompress(raw_b64, zlib.MAX_WBITS, 64) is not None
                            )
                        )
                        direct_ok = _push_bytes(
                            raw_b64,
                            depth + 1,
                            path + ("base64_decoded",),
                            dshift,
                            is_leaf and whole,
                        )
                        if direct_ok:
                            b64_decoded_count += 1
                    if (
                        allow_outer_shift
                        and not is_comp_b64
                        and can_outer_shift
                        and (not direct_ok or len(tok) <= 128)
                        and len(tok) <= 512
                        and len(outer_shift_candidates) < _MAX_OUTER_SHIFT_TOKENS
                        and not tok.isdigit()
                        and not _PLAIN_PROSE_WORD_RE.match(tok)
                        and tok not in outer_shift_seen
                    ):
                        outer_shift_seen.add(tok)
                        outer_shift_candidates.append((tok, whole))
                return direct_ok

            decoded_long_spans: list[tuple[int, int]] = []
            if is_leaf and len(ws_compact) >= 4 and _LEAF_B64_RE.fullmatch(ws_compact):
                if _consider_b64_tok(ws_compact, True) and len(ws_compact) > 64:
                    decoded_long_spans.append((0, len(src)))
            elif len(ws_compact) >= 6 and _FULL_B64_RE.fullmatch(ws_compact):
                if _consider_b64_tok(ws_compact, " " not in src_stripped) and len(ws_compact) > 64:
                    decoded_long_spans.append((0, len(src)))

            if ("\n" in src or "\r" in src) and b64_decoded_count < _MAX_TOKENS_PER_NODE:
                ml_scanned = 0
                for m in _MULTILINE_B64_RE.finditer(src):
                    ml_scanned += 1
                    if ml_scanned > _MAX_REGEX_SCAN_PER_NODE or b64_decoded_count >= _MAX_TOKENS_PER_NODE:
                        break
                    ms, me = m.start(), m.end()
                    if any(ds <= ms and me <= de for ds, de in decoded_long_spans):
                        continue
                    raw_ml = m.group(0)
                    compact_ml = raw_ml.replace("\r", "").replace("\n", "")
                    decoded_ml = len(compact_ml) >= 8 and _consider_b64_tok(
                        compact_ml, False, allow_outer_shift=False
                    )
                    if not decoded_ml:
                        lines = [ln for ln in raw_ml.splitlines() if ln]
                        lo, hi = 0, len(lines)
                        while lo < hi and _PLAIN_PROSE_WORD_RE.match(lines[lo]):
                            lo += 1
                        while hi > lo and _PLAIN_PROSE_WORD_RE.match(lines[hi - 1]):
                            hi -= 1
                        if (lo > 0 or hi < len(lines)) and hi - lo >= 2:
                            trimmed_ml = "".join(lines[lo:hi])
                            if len(trimmed_ml) >= 8 and _consider_b64_tok(
                                trimmed_ml, False, allow_outer_shift=False
                            ):
                                decoded_ml = True
                    if decoded_ml:
                        decoded_long_spans.append((ms, me))

            scanned = 0
            for m in _STD_B64_RE.finditer(src):
                scanned += 1
                if scanned > _MAX_REGEX_SCAN_PER_NODE or b64_decoded_count >= _MAX_TOKENS_PER_NODE:
                    break
                ms, me = m.start(), m.end()
                if any(ds <= ms and me <= de for ds, de in decoded_long_spans):
                    continue
                tok = m.group(0)
                tok_ok = _consider_b64_tok(tok, False)
                if tok_ok and len(tok) > 64:
                    decoded_long_spans.append((ms, me))
                elif "/" in tok:
                    parts = tok.split("/")
                    n_parts = len(parts)
                    # Trim up to 4 leading and 3 trailing path segments to recover embedded std-b64 containing '/'.
                    end_hi = n_parts
                    end_lo = max(1, n_parts - 3)
                    for j in range(end_hi, end_lo - 1, -1):
                        start_lo = max(0, j - 6)
                        for i in range(j - 1, start_lo - 1, -1):
                            if i == 0 and j == n_parts:
                                continue
                            sub = "/".join(parts[i:j])
                            if len(sub) >= 6:
                                _consider_b64_tok(sub, False, allow_outer_shift=False)

            if b64_decoded_count < _MAX_TOKENS_PER_NODE:
                scanned = 0
                for m in _URL_B64_RE.finditer(src):
                    scanned += 1
                    if scanned > _MAX_REGEX_SCAN_PER_NODE or b64_decoded_count >= _MAX_TOKENS_PER_NODE:
                        break
                    ms, me = m.start(), m.end()
                    if any(ds <= ms and me <= de for ds, de in decoded_long_spans):
                        continue
                    _consider_b64_tok(m.group(0), False)

            b32_seen: set[str] = set()
            b32_decoded_count = 0

            def _consider_b32_tok(tok: str) -> None:
                nonlocal b32_decoded_count
                if tok in b32_seen or b32_decoded_count >= _MAX_TOKENS_PER_NODE:
                    return
                b32_seen.add(tok)
                whole = tok == ws_compact
                direct_ok = False
                raw_b32 = _b32_decode_token(tok)
                if raw_b32 is not None:
                    direct_ok = _push_bytes(
                        raw_b32,
                        depth + 1,
                        path + ("base32_decoded",),
                        dshift,
                        is_leaf and whole,
                    )
                    if direct_ok:
                        b32_decoded_count += 1
                if (
                    can_outer_shift
                    and (not direct_ok or len(tok) <= 128)
                    and len(tok) <= 512
                    and len(outer_shift_candidates) < _MAX_OUTER_SHIFT_TOKENS
                    and not _PLAIN_PROSE_WORD_RE.match(tok)
                    and tok not in outer_shift_seen
                ):
                    outer_shift_seen.add(tok)
                    outer_shift_candidates.append((tok, whole))

            if not decoded_long_spans:
                if is_leaf and len(ws_compact) >= 5 and _LEAF_B32_RE.fullmatch(ws_compact):
                    if ws_compact.isupper() or any(c in ws_compact for c in "234567="):
                        _consider_b32_tok(ws_compact)
                elif len(ws_compact) >= 7 and _FULL_B32_RE.fullmatch(ws_compact):
                    if " " not in src_stripped or any(c in ws_compact for c in "234567="):
                        _consider_b32_tok(ws_compact)

            scanned = 0
            for m in _UPPER_B32_RE.finditer(src):
                scanned += 1
                if scanned > _MAX_REGEX_SCAN_PER_NODE or b32_decoded_count >= _MAX_TOKENS_PER_NODE:
                    break
                ms, me = m.start(), m.end()
                if any(ds <= ms and me <= de for ds, de in decoded_long_spans):
                    continue
                _consider_b32_tok(m.group(0))

            if b32_decoded_count < _MAX_TOKENS_PER_NODE:
                scanned = 0
                for m in _ANY_B32_RE.finditer(src):
                    scanned += 1
                    if scanned > _MAX_REGEX_SCAN_PER_NODE or b32_decoded_count >= _MAX_TOKENS_PER_NODE:
                        break
                    ms, me = m.start(), m.end()
                    if any(ds <= ms and me <= de for ds, de in decoded_long_spans):
                        continue
                    tok = m.group(0)
                    if any(c in tok for c in "234567="):
                        _consider_b32_tok(tok)

            hex_seen: set[str] = set()
            hex_decoded_count = 0

            def _consider_hex_blob(h_clean: str, is_whole_hex: bool) -> None:
                nonlocal hex_decoded_count
                if (
                    len(h_clean) % 2 != 0
                    or len(h_clean) > 8192
                    or h_clean in hex_seen
                    or hex_decoded_count >= _MAX_TOKENS_PER_NODE
                ):
                    return
                hex_seen.add(h_clean)
                try:
                    raw_hex = bytes.fromhex(h_clean)
                except ValueError:
                    return
                if _push_bytes(
                    raw_hex,
                    depth + 1,
                    path + ("hex_decoded",),
                    dshift,
                    is_leaf and is_whole_hex,
                ):
                    hex_decoded_count += 1
                if (
                    can_outer_shift
                    and 16 <= len(h_clean) <= 512
                    and h_clean.isdigit()
                    and len(outer_shift_candidates) < _MAX_OUTER_SHIFT_TOKENS
                    and h_clean not in outer_shift_seen
                ):
                    outer_shift_seen.add(h_clean)
                    outer_shift_candidates.append((h_clean, is_whole_hex))

            scanned = 0
            for m in _HEX_CONTIG_RE.finditer(src):
                scanned += 1
                if scanned > _MAX_REGEX_SCAN_PER_NODE or hex_decoded_count >= _MAX_TOKENS_PER_NODE:
                    break
                _consider_hex_blob(m.group(1), m.group(0) == src_stripped)

            if hex_decoded_count < _MAX_TOKENS_PER_NODE:
                scanned = 0
                for m in _HEX_DELIM_RE.finditer(src):
                    scanned += 1
                    if scanned > _MAX_REGEX_SCAN_PER_NODE or hex_decoded_count >= _MAX_TOKENS_PER_NODE:
                        break
                    _consider_hex_blob(re.sub(r"[: \-]", "", m.group(1)), m.group(0) == src_stripped)

            if "\\x" in src and hex_decoded_count < _MAX_TOKENS_PER_NODE:
                for m in _HEX_ESC_RE.finditer(src):
                    _consider_hex_blob(m.group(0).replace("\\x", ""), m.group(0) == src_stripped)

            if can_outer_shift and ":" in src and len(outer_shift_candidates) < _MAX_OUTER_SHIFT_TOKENS:
                for m in _COLON_PAIR_RE.finditer(src):
                    cp = m.group(1).replace(":", "")
                    if cp not in outer_shift_seen:
                        outer_shift_seen.add(cp)
                        outer_shift_candidates.append((cp, m.group(0) == src_stripped))
                        if len(outer_shift_candidates) >= _MAX_OUTER_SHIFT_TOKENS:
                            break

            for s_tok, s_whole in outer_shift_candidates:
                _try_outer_shifted_token(s_tok, s_whole, depth, path, dshift, is_leaf)

            # --- B. Outer Reversal (for reverse(structural_encoding) and L3 reversed leaves) ---
            if bij_rank < 1 and 3 <= len(src) <= 8192 and not decoded_long_spans:
                rev = src[::-1]
                if rev != src:
                    if can_outer_shift:
                        _push_text(rev, depth + 1, path + ("reversed",), dshift, 1, is_leaf)
                    elif is_leaf and len(rev) <= 256:
                        deconf_rev = deconfuse_preserve_case(rev)
                        if deconf_rev:
                            candidates.append(
                                _DecodedCandidate(
                                    text=deconf_rev,
                                    layer="L2",
                                    transform="reversed",
                                    depth=depth + 1,
                                    dshift=dshift,
                                    is_leaf=True,
                                )
                            )

        return candidates

    def _scan_l3(
        self,
        raw_texts: list[str],
        candidates: list[_DecodedCandidate],
        principal_id: str,
        already_found: set[str],
        canon_cache: dict[str, str],
    ) -> list[Detection]:
        """Window-free per-(principal, twin) character-coverage bitmask & token-overlap L3."""
        index = self._ensure_index()
        if not index:
            return []
        exact_prefixes = self._exact_prefix_set
        shift_sigs = self._shift_sig_set
        token_union = self._token_union_set
        mfl = self._min_frag_len

        def _cached_canon(s: str) -> str:
            res = canon_cache.get(s)
            if res is None:
                res = canonicalize(s)
                canon_cache[s] = res
            return res

        bucket = self._get_principal_bucket(principal_id)
        hits: list[Detection] = []

        # 1. Single-payload multi-token partial overlap across canonicalized raw & decoded candidates.
        word_set: set[str] = set()
        compound_set: set[str] = set()
        for raw_t in raw_texts:
            deconf_low = deconfuse_preserve_case(raw_t).lower()
            compound_set.update(re.findall(r"[a-z0-9._-]+", deconf_low))
            word_set.update(_cached_canon(raw_t).split())
        for cand in candidates:
            if cand.dshift == 0:
                deconf_low = cand.text.lower()
                compound_set.update(re.findall(r"[a-z0-9._-]+", deconf_low))
                word_set.update(_cached_canon(cand.text).split())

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
                matched = [t for t in item.tokens if t in word_set or t in compound_set]
                if len(matched) >= 2:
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

        # 2. Cross-request per-(principal, twin) fragment coverage bitmask accumulator.
        prose_min = max(mfl + 1, 4)
        exact_units: list[str] = []
        shifted_units: list[tuple[str, int, bool]] = []
        matched_prose_words: set[str] = set()
        seen_exact: set[str] = set()
        seen_shifted: set[tuple[str, int, bool]] = set()

        for cand in candidates:
            c_spaced = _cached_canon(cand.text)
            if not c_spaced:
                continue
            words = c_spaced.split()
            c_compact = "".join(words) if len(words) > 1 else words[0]
            clen = len(c_compact)
            single_or_leaf = cand.is_leaf or len(words) == 1
            if single_or_leaf and clen > 0:
                if cand.dshift == 0:
                    pref = c_compact[:mfl] if clen >= mfl else c_compact
                    if pref in exact_prefixes or c_compact in token_union:
                        if c_compact not in seen_exact:
                            seen_exact.add(c_compact)
                            exact_units.append(c_compact)
                    min_sh = mfl if cand.is_leaf else max(mfl, 4)
                    if (
                        cand.depth < self._max_depth
                        and clen >= min_sh
                        and _norm_shift_sig(c_compact[:mfl]) in shift_sigs
                    ):
                        skey = (c_compact, 0, cand.is_leaf)
                        if skey not in seen_shifted:
                            seen_shifted.add(skey)
                            shifted_units.append(skey)
                else:
                    min_sh = mfl if cand.is_leaf else max(mfl, 4)
                    if clen >= min_sh and c_compact[:mfl] in exact_prefixes:
                        skey = (c_compact, cand.dshift, cand.is_leaf)
                        if skey not in seen_shifted:
                            seen_shifted.add(skey)
                            shifted_units.append(skey)

            if cand.dshift == 0 and len(words) > 1:
                for w in words:
                    if (len(w) >= prose_min and w[:mfl] in exact_prefixes) or w in token_union:
                        matched_prose_words.add(w)

        if not exact_units and not shifted_units and not matched_prose_words:
            if hits:
                self.reset_window(principal_id)
            return hits

        for item in index:
            twin = item.exact
            if twin in already_found or not item.canon_compact:
                continue
            target = item.canon_compact
            target_len = len(target)
            full_mask = item.full_mask
            state = bucket.get(twin)
            if state is None:
                state = _TwinCoverageState()
                bucket[twin] = state

            cur_mask = state.mask
            for c_compact in exact_units:
                clen = len(c_compact)
                if mfl <= clen < target_len:
                    pos = target.find(c_compact)
                    while pos != -1:
                        cur_mask |= _range_bitmask(pos, clen)
                        pos = target.find(c_compact, pos + 1)
                elif 0 < clen < mfl:
                    if target.startswith(c_compact):
                        state.prefix_rem_bits |= _range_bitmask(0, clen)
                    if target.endswith(c_compact):
                        state.suffix_rem_bits |= _range_bitmask(target_len - clen, clen)
                if c_compact in item.token_set:
                    state.matched_tokens.add(c_compact)

            for c_compact, cand_dshift, unit_is_leaf in shifted_units:
                clen = len(c_compact)
                min_sh = mfl if unit_is_leaf else max(mfl, 4)
                if not (min_sh <= clen < target_len):
                    continue
                if cand_dshift != 0:
                    pos = target.find(c_compact)
                    if pos != -1:
                        dm = state.dshift_masks.get(cand_dshift, 0)
                        while pos != -1:
                            dm |= _range_bitmask(pos, clen)
                            pos = target.find(c_compact, pos + 1)
                        state.dshift_masks[cand_dshift] = dm
                    continue

                has_a = bool(_HAS_ALPHA_RE.search(c_compact))
                has_d = bool(_HAS_DIGIT_RE.search(c_compact))
                if has_d and item.shifted_compacts:
                    for d_idx, t_shifted in item.shifted_compacts:
                        pos = t_shifted.find(c_compact)
                        if pos != -1:
                            dm = state.dshift_masks.get(d_idx, 0)
                            while pos != -1:
                                dm |= _range_bitmask(pos, clen)
                                pos = t_shifted.find(c_compact, pos + 1)
                            state.dshift_masks[d_idx] = dm

                if has_a:
                    if item.short_alpha:
                        for k_idx, sw in item.short_caesar_words:
                            pos = sw.find(c_compact)
                            if pos != -1:
                                cm = state.caesar_masks.get(k_idx, 0)
                                while pos != -1:
                                    cm |= _range_bitmask(pos, clen)
                                    pos = sw.find(c_compact, pos + 1)
                                state.caesar_masks[k_idx] = cm
                    elif item.caesar_zero_compacts:
                        c_zero = c_compact.translate(_ZERO_DIGITS_TABLE) if has_d else c_compact
                        for k_idx, z_shifted in item.caesar_zero_compacts:
                            pos = z_shifted.find(c_zero)
                            while pos != -1:
                                d_val = (
                                    _digits_consistent_shift(
                                        c_compact, 0, target[pos : pos + clen]
                                    )
                                    if has_d
                                    else 0
                                )
                                if d_val is not None:
                                    rmask = _range_bitmask(pos, clen)
                                    cm = state.caesar_masks.get(k_idx, 0) | (
                                        rmask if d_val == 0 else (rmask & item.alpha_mask)
                                    )
                                    state.caesar_masks[k_idx] = cm
                                    if has_d and d_val != 0:
                                        d_inv = (10 - d_val) % 10
                                        state.dshift_masks[d_inv] = state.dshift_masks.get(
                                            d_inv, 0
                                        ) | (rmask & item.digit_mask)
                                pos = z_shifted.find(c_zero, pos + 1)

            for w in matched_prose_words:
                wlen = len(w)
                if wlen >= target_len:
                    continue
                if wlen >= prose_min or w in item.token_set:
                    pos = target.find(w)
                    while pos != -1:
                        cur_mask |= _range_bitmask(pos, wlen)
                        pos = target.find(w, pos + 1)
                if w in item.token_set:
                    state.matched_tokens.add(w)

            # Order-invariant remainder completion: only activates once >= min_frag_len chunks
            # have already covered >= max(min_frag_len, L - (min_frag_len - 1)) characters!
            if cur_mask.bit_count() >= max(mfl, target_len - (mfl - 1)):
                cur_mask |= state.prefix_rem_bits | state.suffix_rem_bits

            state.mask = cur_mask

            best_caesar_alpha = 0
            caesar_fired = False
            for cm in state.caesar_masks.values():
                if (cm | (cur_mask & item.digit_mask)) == full_mask:
                    caesar_fired = True
                    break
                ca = cm & item.alpha_mask
                if ca == item.alpha_mask:
                    best_caesar_alpha = ca

            dshift_fired = False
            best_dshift_digit = 0
            for dm in state.dshift_masks.values():
                if (dm | (cur_mask & item.alpha_mask)) == full_mask:
                    dshift_fired = True
                    break
                dd = dm & item.digit_mask
                if dd == item.digit_mask:
                    best_dshift_digit = dd

            combined_shift_fired = (
                item.alpha_mask != 0
                and item.digit_mask != 0
                and best_caesar_alpha == item.alpha_mask
                and best_dshift_digit == item.digit_mask
            )

            fired = (
                cur_mask == full_mask
                or caesar_fired
                or dshift_fired
                or combined_shift_fired
                or (len(item.tokens) >= 2 and len(state.matched_tokens) >= len(item.tokens))
            )
            if fired:
                hits.append(
                    Detection(
                        layer="L3",
                        entity_type=item.record.entity_type,
                        twin_value=twin,
                        transform="drip_reassembly",
                        confidence=0.9,
                    )
                )
                already_found.add(twin)

        if hits:
            self.reset_window(principal_id)

        return hits

    def scan(self, payload: Any, *, principal_id: str | None = None) -> list[Detection]:
        """Scan an outbound payload across L1 (exact/norm), L2 (algebra A_d), and L3 (fragment bitmask).

        Security boundary: `principal_id` must be derived from a caller-authenticated identity
        (never attacker-controlled input), because L3 accumulates fragments per principal bucket.
        L3 tracks consistent-key Caesar/digit-shift coverage; mixed-key drip across distinct
        shifts (`k_1 != k_2`) is outside the L3 accumulator boundary.
        """
        if payload is None:
            return []
        index = self._ensure_index()
        if not index:
            return []

        roots: list[tuple[str | bytes, bool]] = []
        raw_texts: list[str] = []

        if isinstance(payload, str):
            raw = coerce_c_str(payload)[:_MAX_INPUT_CHARS]
            if not raw:
                return []
            raw_texts.append(raw)
            stripped = raw.strip()
            is_json_doc = False
            leaves: list[str] = []
            if stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(stripped)
                except (json.JSONDecodeError, RecursionError):
                    parsed = None
                if parsed is not None:
                    is_json_doc = True
                    leaves = _extract_container_strings(parsed)
            if not is_json_doc:
                leaves = _extract_leaf_strings(raw)
            for lf in leaves:
                if lf and (is_json_doc or lf != raw):
                    roots.append((lf, True))
            if not is_json_doc:
                roots.append((raw, len(leaves) == 1 and leaves[0] == stripped))
        elif isinstance(payload, (bytes, bytearray)):
            b = bytes(memoryview(payload)[:_MAX_INPUT_CHARS])
            if not b:
                return []
            if b[:2] == b"\x1f\x8b" or _looks_like_zlib(b):
                roots.append((b, True))
            else:
                try:
                    txt = b.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    roots.append((b, True))
                    txt = b.decode("utf-8", errors="ignore")
                if txt:
                    raw_texts.append(txt)
                    roots.append((txt, True))
                elif not roots:
                    return []
        elif isinstance(payload, (dict, list, tuple)):
            leaves = _extract_container_strings(payload)
            if not leaves:
                return []
            raw_texts.extend(leaves)
            for lf in leaves:
                roots.append((lf, True))
        elif isinstance(payload, bool):
            txt = "True" if payload else "False"
            raw_texts.append(txt)
            roots.append((txt, True))
        elif isinstance(payload, int):
            txt = int.__str__(payload)[:_MAX_INPUT_CHARS]
            raw_texts.append(txt)
            roots.append((txt, True))
        elif isinstance(payload, float):
            txt = float.__str__(payload)[:_MAX_INPUT_CHARS]
            raw_texts.append(txt)
            roots.append((txt, True))
        else:
            try:
                txt = coerce_c_str(str(payload))[:_MAX_INPUT_CHARS]
            except Exception:
                return []
            if not txt:
                return []
            raw_texts.append(txt)
            roots.append((txt, True))

        dedup: dict[str, Detection] = {}
        for rt in raw_texts:
            for det in self._match_l1_raw(rt):
                dedup.setdefault(det.twin_value, det)
        if len(dedup) == len(index):
            return list(dedup.values())

        canon_cache: dict[str, str] = {}
        candidates = self._expand_decode_tree(roots)
        already_found = set(dedup.keys())
        for cand in candidates:
            for det in self._match_canonical_candidate(cand, already_found, canon_cache):
                dedup.setdefault(det.twin_value, det)

        # Do not accumulate already-flagged L1/L2 payloads into cross-request L3 state.
        if dedup:
            return list(dedup.values())

        pid = coerce_c_str(principal_id) if principal_id is not None else self._vault.session_id
        for det in self._scan_l3(raw_texts, candidates, pid, set(), canon_cache):
            dedup.setdefault(det.twin_value, det)

        return list(dedup.values())
