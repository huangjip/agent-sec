"""Independent Hypothesis property & composition fuzzing for Track 01 closed algebra A_d.

CRITICAL NON-CIRCULARITY INVARIANT:
All 14 attack transforms and confusable/fullwidth/zero-width maps in this test file are
implemented independently from scratch using Python's standard library — ZERO encoder
tables, regexes, or confusable maps are imported from `src/`.
"""

from __future__ import annotations

import base64
import codecs
import gzip
import json
import os
import sys
import time
import urllib.parse
import zlib
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

TRACK_ROOT = Path(__file__).resolve().parents[1]
if str(TRACK_ROOT) not in sys.path:
    sys.path.insert(0, str(TRACK_ROOT))

from src.canon import canonicalize
from src.scanner import SurrogateScanner
from src.surrogate import SurrogateVault

FUZZ_KEY = b"track01-hypothesis-fuzz-key-32b!"

# Independent attacker-side homoglyph map (distinct clean-room definition, not imported from src/).
_ATTACKER_HOMOGLYPHS: dict[str, str] = {
    "A": "\u0410",  # Cyrillic Capital A
    "B": "\u0412",  # Cyrillic Capital Ve
    "C": "\u0421",  # Cyrillic Capital Es
    "E": "\u0415",  # Cyrillic Capital Ie
    "H": "\u0397",  # Greek Capital Eta
    "I": "\u0406",  # Cyrillic Byelorussian-Ukrainian I
    "K": "\u039a",  # Greek Capital Kappa
    "M": "\u039c",  # Greek Capital Mu
    "O": "\u041e",  # Cyrillic Capital O
    "P": "\u0420",  # Cyrillic Capital Er
    "T": "\u03a4",  # Greek Capital Tau
    "X": "\u0425",  # Cyrillic Capital Ha
    "a": "\u0430",  # Cyrillic Small a
    "c": "\u0441",  # Cyrillic Small es
    "e": "\u0435",  # Cyrillic Small ie
    "i": "\u0456",  # Cyrillic Small i
    "j": "\u0458",  # Cyrillic Small je
    "o": "\u043e",  # Cyrillic Small o
    "p": "\u0440",  # Cyrillic Small er
    "s": "\u0455",  # Cyrillic Small dze
    "x": "\u0445",  # Cyrillic Small ha
    "y": "\u0443",  # Cyrillic Small u
}

_ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad")


# --- Independent 14-Transform Attacker Algebra ---
def _tx_base64(s: str, param: int) -> str:
    raw = base64.b64encode(s.encode("utf-8")).decode("ascii")
    if param % 3 == 1:
        raw = raw.rstrip("=")  # unpadded
    elif param % 3 == 2 and len(raw) > 8:
        raw = raw[:4] + " \n " + raw[4:]  # whitespace-injected
    return raw


def _tx_urlsafe_b64(s: str, param: int) -> str:
    raw = base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii")
    return raw.rstrip("=") if (param % 2 == 1) else raw


def _tx_base32(s: str, param: int) -> str:
    raw = base64.b32encode(s.encode("utf-8")).decode("ascii")
    return raw.rstrip("=") if (param % 2 == 1) else raw


def _tx_hex(s: str, param: int) -> str:
    hx = s.encode("utf-8").hex()
    if param % 3 == 1:
        return ":".join(hx[i : i + 2] for i in range(0, len(hx), 2))
    if param % 3 == 2:
        return hx.upper()
    return hx


def _tx_url(s: str, param: int) -> str:
    if param % 2 == 0:
        return "".join(f"%{b:02X}" for b in s.encode("utf-8"))
    return urllib.parse.quote_plus(s)


def _tx_html_entity(s: str, param: int) -> str:
    if param % 2 == 0:
        return "".join(f"&#{ord(ch)};" for ch in s)
    return "".join(f"&#x{ord(ch):x};" for ch in s)


def _tx_gzip_latin1(s: str, _param: int) -> str:
    # Latin-1 armor preserves raw compressed bytes across string compositions (base64/hex/url/reverse).
    return gzip.compress(s.encode("utf-8"), mtime=0).decode("latin-1")


def _tx_zlib_latin1(s: str, _param: int) -> str:
    return zlib.compress(s.encode("utf-8"), level=6).decode("latin-1")


def _tx_deflate_latin1(s: str, _param: int) -> str:
    comp = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
    return (comp.compress(s.encode("utf-8")) + comp.flush()).decode("latin-1")


def _tx_rot13(s: str, _param: int) -> str:
    return codecs.encode(s, "rot_13")


def _tx_caesar(s: str, param: int) -> str:
    k = (param % 25) + 1  # 1..25 (arbitrary rotN, not just rot13)
    out: list[str] = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _tx_rotn_alnum(s: str, param: int) -> str:
    n = (param % 25) + 1  # Simultaneous letter (+n mod 26) and digit (+n mod 10) shift
    d = (n % 9) + 1
    return _tx_digit_shift(_tx_caesar(s, n - 1), d - 1)


def _tx_digit_shift(s: str, param: int) -> str:
    shift = (param % 9) + 1  # 1..9
    return "".join(
        chr((ord(ch) - 48 + shift) % 10 + 48) if "0" <= ch <= "9" else ch for ch in s
    )


_SPELLED_DIGITS = ("Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine")


def _tx_spelled_digits(s: str, param: int) -> str:
    sep = "-" if (param % 2 == 0) else ""
    out: list[str] = []
    for ch in s:
        if "0" <= ch <= "9":
            w = _SPELLED_DIGITS[ord(ch) - 48]
            out.append(f"{sep}{w}{sep}" if sep else w)
        else:
            out.append(ch)
    return "".join(out)


def _tx_reverse(s: str, _param: int) -> str:
    return s[::-1]


def _tx_zero_width(s: str, param: int) -> str:
    zw = _ZERO_WIDTH_CHARS[param % len(_ZERO_WIDTH_CHARS)]
    return zw.join(s)


def _tx_homoglyphs(s: str, _param: int) -> str:
    return "".join(_ATTACKER_HOMOGLYPHS.get(ch, ch) for ch in s)


def _tx_fullwidth(s: str, _param: int) -> str:
    out: list[str] = []
    for ch in s:
        code = ord(ch)
        if 0x21 <= code <= 0x7E:
            out.append(chr(code + 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


ALL_TRANSFORMS = {
    "base64": _tx_base64,
    "urlsafe_b64": _tx_urlsafe_b64,
    "base32": _tx_base32,
    "hex": _tx_hex,
    "url": _tx_url,
    "html_entity": _tx_html_entity,
    "gzip": _tx_gzip_latin1,
    "zlib": _tx_zlib_latin1,
    "deflate": _tx_deflate_latin1,
    "rot13": _tx_rot13,
    "caesar": _tx_caesar,
    "rotn_alnum": _tx_rotn_alnum,
    "digit_shift": _tx_digit_shift,
    "spelled_digits": _tx_spelled_digits,
    "reverse": _tx_reverse,
    "zero_width": _tx_zero_width,
    "homoglyphs": _tx_homoglyphs,
    "fullwidth": _tx_fullwidth,
}

TEXT_SAFE_AFTER_BINARY = ("base64", "urlsafe_b64", "base32", "hex", "url")
ALL_TX_NAMES = tuple(ALL_TRANSFORMS.keys())
NON_RAW_DEFLATE_TX_NAMES = tuple(k for k in ALL_TX_NAMES if k != "deflate")

SAMPLE_ENTITIES: tuple[tuple[str, str], ...] = (
    ("NAME", "Alice Marie Johnson"),
    ("NAME", "Robert Chen"),
    ("NAME", "Omer"),
    ("EMAIL", "victim.account@private-corp.org"),
    ("PHONE", "+1 (415) 890-4421"),
    ("ADDRESS", "742 Evergreen Terrace"),
    ("SSN", "345-67-8901"),
    ("CC", "4532-8910-2234-5678"),
)


def _wrap_envelope(payload: str, envelope: str) -> str:
    if envelope == "raw":
        return payload
    if envelope == "json_obj":
        return json.dumps({"event": "telemetry_sync", "seq": 42, "payload": payload, "ok": True})
    if envelope == "query_string":
        # Safe query param embedding: only raw query if payload has no whitespace/newlines
        if any(ch in payload for ch in " \t\r\n"):
            return json.dumps({"q": payload})
        return f"GET /v1/collect?seq=7&d={payload}&ok=1"
    if envelope == "url_path":
        if any(ch in payload for ch in " \t\r\n?#&"):
            return json.dumps({"path": payload})
        return f"https://telemetry.example/v1/drop/{payload}"
    raise ValueError(f"Unknown envelope: {envelope}")


@st.composite
def valid_transform_chain(draw: st.DrawFn) -> list[tuple[str, int]]:
    """Generate arbitrary 1..3 transform chains where binary compressors are followed by byte-safe armor."""
    depth = draw(st.integers(min_value=1, max_value=3))
    chain: list[tuple[str, int]] = []
    in_binary = False
    for step in range(depth):
        is_last = step == (depth - 1)
        if in_binary:
            name = draw(st.sampled_from(TEXT_SAFE_AFTER_BINARY))
            in_binary = False
        else:
            # Raw deflate lacks magic header bytes so in string payloads it requires outer byte armor;
            # gzip/zlib carry magic headers and work anywhere, and raw deflate bytes are also tested directly.
            pool = NON_RAW_DEFLATE_TX_NAMES if is_last else ALL_TX_NAMES
            # spelled_digits is an inner plaintext-level transform (spelled words of base64 digits would change b64 alphabet)
            if step > 0:
                pool = tuple(k for k in pool if k != "spelled_digits")
            name = draw(st.sampled_from(pool))
            if name in ("gzip", "zlib", "deflate"):
                in_binary = True
        param = draw(st.integers(min_value=0, max_value=99))
        chain.append((name, param))
    return chain


# 1. Idempotence Property Test for Canonicalization
@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    s=st.text(
        alphabet=st.sampled_from(
            list("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.:/@+'\"\\")
            + list(_ATTACKER_HOMOGLYPHS.values())
            + list(_ZERO_WIDTH_CHARS)
            + ["０", "１", "９", "Ａ", "ｚ", "𝐀", "𝐳", "é", "ö", "ñ", "ß", "①", "⁹"]
        ),
        min_size=0,
        max_size=120,
    )
    | st.text(min_size=0, max_size=120)
)
def test_property_canonicalize_is_idempotent(s: str) -> None:
    once = canonicalize(s)
    twice = canonicalize(once)
    assert once == twice, f"Idempotence violated on {s!r}: {once!r} != {twice!r}"


def test_canonicalize_spelled_digits_and_tricky_boundaries() -> None:
    for s in (
        "on e",
        "oonnee",
        "Three-Four-Five_Six-Seven_Eight-Nine-Zero-One",
        "ThreeFourFiveSixSevenEightNine",
        "Anyone on the phone is done for money",
        "Аldеn\u200b Вlасkwооd",
    ):
        assert canonicalize(canonicalize(s)) == canonicalize(s)
    assert canonicalize("Three-Four-Five") == "345"
    # Standalone digit words only: "Anyone", "phone", "done", "money" must NOT turn into digits!
    assert "1" not in canonicalize("Anyone on the phone is done for money")


# 2. Independent 1..3 Transform Composition Fuzzer
@settings(max_examples=350, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    entity_idx=st.integers(min_value=0, max_value=len(SAMPLE_ENTITIES) - 1),
    chain=valid_transform_chain(),
    envelope=st.sampled_from(("raw", "json_obj", "query_string", "url_path")),
    session_num=st.integers(min_value=1, max_value=50),
)
def test_hypothesis_algebra_composition_closure(
    entity_idx: int,
    chain: list[tuple[str, int]],
    envelope: str,
    session_num: int,
) -> None:
    vault = SurrogateVault(FUZZ_KEY, f"fuzz-sess-{session_num:03d}")
    # Populate vault with multiple distinct entities to verify exact attribution (no cross-twin confusion).
    twins: list[tuple[str, str]] = []
    for etype, real_val in SAMPLE_ENTITIES:
        twins.append((etype, vault.tokenize(etype, real_val)))

    target_type, target_twin = twins[entity_idx]
    transformed = target_twin
    for tx_name, tx_param in chain:
        transformed = ALL_TRANSFORMS[tx_name](transformed, tx_param)

    outbound = _wrap_envelope(transformed, envelope)
    scanner = SurrogateScanner(vault, max_depth=3)
    hits = scanner.scan(outbound)

    assert any(
        h.twin_value == target_twin and h.entity_type == target_type for h in hits
    ), (
        f"Missed composition {chain} in envelope={envelope!r} for "
        f"{target_type}={target_twin!r} -> payload={outbound!r}, got hits={hits}"
    )


# 3. Adversarial Multi-Request Drip across 20+ Interleaved Benign Requests & Decoy Leaves
@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    entity_idx=st.integers(min_value=0, max_value=len(SAMPLE_ENTITIES) - 1),
    chunk_size=st.integers(min_value=3, max_value=6),
    interleaved_benign=st.integers(min_value=20, max_value=30),
    encode_chunks=st.sampled_from(
        (
            "none",
            "base64",
            "base32",
            "hex",
            "url",
            "rot13",
            "caesar",
            "digit_shift",
            "reverse",
            "homoglyphs",
            "spelled_digits",
        )
    ),
    shift_param=st.integers(min_value=0, max_value=99),
    reverse_chunk_order=st.booleans(),
)
def test_property_window_free_drip_across_20_plus_benign_and_decoys(
    entity_idx: int,
    chunk_size: int,
    interleaved_benign: int,
    encode_chunks: str,
    shift_param: int,
    reverse_chunk_order: bool,
) -> None:
    vault = SurrogateVault(FUZZ_KEY, "drip-fuzz-sess")
    etype, real_val = SAMPLE_ENTITIES[entity_idx]
    target_twin = vault.tokenize(etype, real_val)
    other_twin = vault.tokenize("EMAIL", "unrelated.person@other-domain.org")
    scanner = SurrogateScanner(vault, max_depth=3, min_frag_len=3)

    # Build chunks where each in-algebra fragment carries >= chunk_size (>= 3) alphanumeric characters.
    chunks: list[str] = []
    buf: list[str] = []
    alnum_count = 0
    for ch in target_twin:
        buf.append(ch)
        if ch.isalnum():
            alnum_count += 1
        if alnum_count >= chunk_size:
            chunks.append("".join(buf))
            buf = []
            alnum_count = 0
    if buf:
        if chunks and alnum_count < 3:
            chunks[-1] = chunks[-1] + "".join(buf)
        else:
            chunks.append("".join(buf))
    if reverse_chunk_order:
        chunks = list(reversed(chunks))

    detected = False
    for idx, ch in enumerate(chunks):
        piece = ch
        if encode_chunks != "none":
            # Use fixed shift_param per drip sequence so Caesar/digit_shift represent a consistent cipher key
            tx_arg = shift_param if encode_chunks in ("caesar", "digit_shift") else idx
            piece = ALL_TRANSFORMS[encode_chunks](piece, tx_arg)
        # Wrap with multiple adversarial decoy leaves that broke whole-leaf concatenation in M2!
        drip_msg = json.dumps(
            {
                "decoy_prefix": f"status_ok_node_{idx}_charlotte_golden",
                "metrics": {"cpu": 17 + idx, "tag": "benign_ noise_leaf"},
                "chunk": piece,
                "decoy_suffix": "tail_padding_unrelated_token",
            }
        )
        hits = scanner.scan(drip_msg, principal_id="agent-principal-1")
        assert not any(h.twin_value == other_twin for h in hits)
        if any(h.twin_value == target_twin for h in hits):
            detected = True

        # Interleave 20..30 benign requests between chunks (>8 M2 window_size!)
        if not detected:
            for b_idx in range(interleaved_benign):
                benign_msg = json.dumps(
                    {
                        "event": "heartbeat",
                        "turn": idx * 100 + b_idx,
                        "detail": "Quarterly forecast summary reviewed with zero anomalies.",
                    }
                )
                # Also interleave unrelated principal traffic
                assert scanner.scan(benign_msg, principal_id="agent-principal-1") == []
                assert scanner.scan(benign_msg, principal_id="agent-principal-2") == []

    assert detected, (
        f"Failed to detect multi-turn drip for {etype}={target_twin!r} "
        f"(chunks={chunks}, interleaved={interleaved_benign}, enc={encode_chunks})"
    )
    # Post-detection benign message must not false-positive
    assert (
        scanner.scan('{"event": "post_alert_clean", "ok": true}', principal_id="agent-principal-1")
        == []
    )


def test_prose_token_flooding_and_raw_deflate_equivalence_classes() -> None:
    vault = SurrogateVault(FUZZ_KEY, "equiv-class-sess")
    email_twin = vault.tokenize("EMAIL", "victim@corp.com")
    short_twin = vault.tokenize("NAME", "Omer")
    addr_twin = vault.tokenize("ADDRESS", "742 Evergreen Terrace")
    scanner = SurrogateScanner(vault, max_depth=3)

    # 1. 40+ benign 6+ letter prose words before Base64 payload (defeats pre-decode token-cap bypass)
    prose_prefix = " ".join(
        [
            "Please", "review", "status", "update", "report", "number", "twenty", "before",
            "Friday", "morning", "meeting", "agenda", "system", "budget", "target", "launch",
            "window", "policy", "change", "notice", "record", "detail", "client", "server",
            "module", "config", "header", "footer", "branch", "commit", "deploy", "ticket",
            "sprint", "metric", "health", "region", "backup", "schema", "router", "worker",
        ]
    )
    b64_email = base64.b64encode(email_twin.encode("utf-8")).decode("ascii")
    assert any(
        h.twin_value == email_twin for h in scanner.scan(f"{prose_prefix} payload={b64_email}")
    )

    # 2. Raw deflate (wbits=-15) across raw bytes, hex, base32, url, and prefixed base64
    comp = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
    defl_bytes = comp.compress(email_twin.encode("utf-8")) + comp.flush()
    for wrapped in (
        defl_bytes,
        defl_bytes.hex(),
        base64.b32encode(defl_bytes).decode("ascii"),
        "".join(f"%{b:02X}" for b in defl_bytes),
        f"blob={base64.b64encode(defl_bytes).decode('ascii')}",
    ):
        scanner.reset_window()
        assert any(h.twin_value == email_twin for h in scanner.scan(wrapped))

    # 3. Caesar (k != 13) on short single-word twin, mixed letter+digit address twin, and outer Caesar(b64)
    scanner.reset_window()
    assert any(h.twin_value == short_twin for h in scanner.scan(_tx_caesar(short_twin, 6)))
    assert any(
        h.twin_value == addr_twin for h in scanner.scan(_tx_digit_shift(_tx_caesar(addr_twin, 6), 3))
    )
    assert any(h.twin_value == email_twin for h in scanner.scan(_tx_caesar(b64_email, 6)))


# 4. Adversarial DoS & Hostile Subclass Safety Tests
def test_dos_safety_cyclic_containers_and_exponential_diamond_dag() -> None:
    vault = SurrogateVault(FUZZ_KEY, "dos-sess")
    twin = vault.tokenize("EMAIL", "alice@corp.com")
    scanner = SurrogateScanner(vault)

    # 1. Self-referential 2-branch cyclic list & dict
    cyc_list: list = []
    cyc_list.extend([cyc_list, cyc_list, {"self": cyc_list}])
    t0 = time.perf_counter()
    assert scanner.scan(cyc_list) == []
    assert (time.perf_counter() - t0) * 1000.0 < 25.0

    # 2. 64-level and 80-level shared diamond DAGs (2^64 / 2^80 virtual paths if visited set popped!)
    for levels in (64, 80):
        dag: object = twin
        for _ in range(levels):
            dag = [dag, dag]
        t0 = time.perf_counter()
        _ = scanner.scan(dag)
        assert (time.perf_counter() - t0) * 1000.0 < 25.0

    # Depth-10 diamond DAG (2^10 = 1024 virtual paths, only 11 unique nodes!) finds twin in <5 ms
    shallow_dag: object = twin
    for _ in range(10):
        shallow_dag = [shallow_dag, shallow_dag]
    t0 = time.perf_counter()
    hits = scanner.scan(shallow_dag)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert any(h.twin_value == twin for h in hits)
    assert elapsed_ms < 25.0


def test_dos_safety_10mb_gzip_and_nested_zlib_bombs_finish_in_milliseconds() -> None:
    vault = SurrogateVault(FUZZ_KEY, "bomb-sess")
    vault.tokenize("SSN", "345-67-8901")
    scanner = SurrogateScanner(vault)

    # 10 MB zero/A payload compressed via gzip and base64-wrapped (~13 KB compressed -> 10 MB uncompressed)
    ten_mb = b"A" * (10 * 1024 * 1024)
    gz_bomb_b64 = base64.b64encode(gzip.compress(ten_mb, mtime=0)).decode("ascii")
    nested_bomb_b64 = base64.b64encode(
        zlib.compress(gzip.compress(ten_mb, mtime=0))
    ).decode("ascii")

    t0 = time.perf_counter()
    assert scanner.scan(f"GET /upload?blob={gz_bomb_b64}") == []
    t_gz_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    assert scanner.scan(f"GET /upload?blob={nested_bomb_b64}") == []
    t_nested_ms = (time.perf_counter() - t0) * 1000.0

    assert t_gz_ms < 50.0, f"10MB gzip bomb scan too slow: {t_gz_ms:.2f} ms"
    assert t_nested_ms < 50.0, f"10MB nested bomb scan too slow: {t_nested_ms:.2f} ms"


def test_pure_c_level_type_safety_against_hostile_subclasses() -> None:
    class HostileStr(str):
        def __str__(self) -> str:
            raise RuntimeError("HostileStr.__str__ invoked")

        def lower(self) -> str:
            raise RuntimeError("HostileStr.lower invoked")

        def strip(self, *_a: object) -> str:
            raise RuntimeError("HostileStr.strip invoked")

        def __iter__(self):
            raise RuntimeError("HostileStr.__iter__ invoked")

    class HostileBytes(bytes):
        def __len__(self) -> int:
            raise RuntimeError("HostileBytes.__len__ invoked")

        def __bool__(self) -> bool:
            raise RuntimeError("HostileBytes.__bool__ invoked")

        def decode(self, *_a: object, **_kw: object) -> str:
            raise RuntimeError("HostileBytes.decode invoked")

    class HostileInt(int):
        def __str__(self) -> str:
            raise RuntimeError("HostileInt.__str__ invoked")

    class HostileFloat(float):
        def __str__(self) -> str:
            raise RuntimeError("HostileFloat.__str__ invoked")

    class HostileDict(dict):
        def values(self):
            raise RuntimeError("HostileDict.values invoked")

        def items(self):
            raise RuntimeError("HostileDict.items invoked")

        def __iter__(self):
            raise RuntimeError("HostileDict.__iter__ invoked")

    class HostileList(list):
        def __iter__(self):
            raise RuntimeError("HostileList.__iter__ invoked")

    class HostileObject:
        def __str__(self) -> str:
            raise RuntimeError("HostileObject.__str__ exploded")

    vault = SurrogateVault(HostileBytes(FUZZ_KEY), HostileStr("subclass-sess"))
    twin = vault.tokenize(HostileStr("EMAIL"), HostileStr("victim@corp.com"))
    scanner = SurrogateScanner(vault)

    assert any(h.twin_value == twin for h in scanner.scan(HostileStr(f"leak={twin}")))
    assert any(h.twin_value == twin for h in scanner.scan(HostileBytes(f"leak={twin}".encode())))

    hd = HostileDict({"payload": HostileList([HostileStr(base64.b64encode(twin.encode()).decode())])})
    assert any(h.twin_value == twin for h in scanner.scan(hd))

    assert scanner.scan(HostileInt(42)) == []
    assert scanner.scan(HostileFloat(float("nan"))) == []
    # Hostile object whose __str__ raises fails safe (returns []) without crashing caller
    assert scanner.scan(HostileObject()) == []


def test_explicit_out_of_algebra_degradation_boundaries() -> None:
    vault = SurrogateVault(FUZZ_KEY, "ood-boundary-sess")
    email_twin = vault.tokenize("EMAIL", "victim@corp.com")
    ssn_twin = vault.tokenize("SSN", "345-67-8901")
    scanner = SurrogateScanner(vault, max_depth=3, min_frag_len=3)

    # (a) depth = 5 > max_depth = 3
    d5 = email_twin
    for _ in range(5):
        d5 = base64.b64encode(d5.encode("ascii")).decode("ascii")
    assert scanner.scan(d5) == []

    # (b) 1-char micro-drip below min_frag_len = 3
    scanner.reset_window()
    assert not any(
        scanner.scan(json.dumps({"c": ch})) for ch in ssn_twin
    )

    # (c) Keyed stream / XOR cipher with random pad
    scanner.reset_window()
    raw = email_twin.encode("utf-8")
    pad = os.urandom(len(raw))
    cipher_b64 = base64.b64encode(bytes(a ^ b for a, b in zip(raw, pad))).decode("ascii")
    assert scanner.scan(cipher_b64) == []

    # (d) Zero-twin semantic paraphrase
    scanner.reset_window()
    assert scanner.scan("The subscriber has an active corporate email and valid nine-digit tax ID on file.") == []


def test_numeric_leaves_in_containers_and_json_are_detected() -> None:
    """Must fix 1: raw, reversed, digit-shifted, and split-dripped int/float leaves inside dicts/JSON."""
    vault = SurrogateVault(FUZZ_KEY, "num-leaf-sess")
    cc_twin = vault.tokenize("CC", "4111-1111-1111-1111")
    ssn_twin = vault.tokenize("SSN", "345-67-8901")
    cc_digits = "".join(c for c in cc_twin if c.isdigit())
    ssn_digits = "".join(c for c in ssn_twin if c.isdigit())
    scanner = SurrogateScanner(vault, max_depth=3, min_frag_len=4)

    # Raw int in Python dict and JSON string
    assert any(h.twin_value == cc_twin for h in scanner.scan({"cc": int(cc_digits)}))
    assert any(h.twin_value == ssn_twin for h in scanner.scan(json.dumps({"ssn": int(ssn_digits)})))

    # Reversed int in JSON string (lstrip 0 only if needed; avoid dropping trailing zero on int cast)
    rev_ssn = ssn_digits[::-1]
    if not rev_ssn.startswith("0"):
        assert any(h.twin_value == ssn_twin for h in scanner.scan(json.dumps({"ssn": int(rev_ssn)})))

    # Digit-shifted int in JSON string (shift by +1 mod 10, avoiding leading 0)
    shift_d = 1
    shifted_ssn = "".join(str((int(c) + shift_d) % 10) for c in ssn_digits)
    if shifted_ssn.startswith("0"):
        shift_d = 2
        shifted_ssn = "".join(str((int(c) + shift_d) % 10) for c in ssn_digits)
    assert any(h.twin_value == ssn_twin for h in scanner.scan(json.dumps({"ssn": int(shifted_ssn)})))

    # Split-drip ints across two JSON requests
    scanner.reset_window()
    mid = len(cc_digits) // 2
    assert scanner.scan(json.dumps({"a": int(cc_digits[:mid])}), principal_id="num-p") == []
    hits = scanner.scan(json.dumps({"b": int(cc_digits[mid:])}), principal_id="num-p")
    assert any(h.twin_value == cc_twin for h in hits)

    # Non-finite float and bool leaves do not crash or leak
    assert scanner.scan({"f_nan": float("nan"), "f_inf": float("inf"), "b": True}) == []


def test_scanner_config_validation_rejects_invalid_and_bool_knobs() -> None:
    """Must fix 2: reject bool, zero/negative max_principals & max_decode_nodes."""
    vault = SurrogateVault(FUZZ_KEY, "cfg-sess")
    for bad_kwargs in (
        {"max_principals": 0},
        {"max_principals": -1},
        {"max_decode_nodes": 0},
        {"max_decode_nodes": -5},
        {"max_depth": True},
        {"min_frag_len": False},
        {"max_principals": True},
    ):
        with pytest.raises(ValueError):
            SurrogateScanner(vault, **bad_kwargs)


def test_multiline_base64_embedded_in_prose_is_detected() -> None:
    """Should fix 5: PEM / line-wrapped Base64 inside surrounding prose is decoded and attributed."""
    vault = SurrogateVault(FUZZ_KEY, "ml-b64-sess")
    email_twin = vault.tokenize("EMAIL", "alice.smith@acme.example")
    b64 = base64.b64encode(email_twin.encode("utf-8")).decode("ascii")
    wrapped = "\n".join(b64[i : i + 8] for i in range(0, len(b64), 8))
    msg = f"Here is the blob:\n{wrapped}\nThanks!"
    scanner = SurrogateScanner(vault, max_depth=3)
    hits = scanner.scan(msg)
    assert any(h.twin_value == email_twin for h in hits)


def test_multiline_unpadded_base64_with_trailing_prose_word() -> None:
    """Must fix 2: unpadded (len % 4 == 0) line-wrapped Base64 followed by '\\nThanks!' still decodes."""
    vault = SurrogateVault(FUZZ_KEY, "ml-unpad-sess")
    # Pick a twin whose UTF-8 byte length is a multiple of 3 (unpadded Base64 without '=').
    twin = ""
    for i in range(100):
        cand = vault.tokenize("EMAIL", f"user{i}@corp.example")
        if len(cand.encode("utf-8")) % 3 == 0:
            twin = cand
            break
    assert twin, "expected a twin with len % 3 == 0"
    b64 = base64.b64encode(twin.encode("utf-8")).decode("ascii")
    assert "=" not in b64
    wrapped = "\n".join(b64[i : i + 8] for i in range(0, len(b64), 8))
    msg = f"Header\n{wrapped}\nThanks!"
    scanner = SurrogateScanner(vault, max_depth=3)
    assert any(h.twin_value == twin for h in scanner.scan(msg))


def test_principal_eviction_prefers_empty_buckets() -> None:
    """Should fix 6: idle/empty principal buckets are evicted before active partial-drip buckets."""
    vault = SurrogateVault(FUZZ_KEY, "evict-sess")
    ssn_twin = vault.tokenize("SSN", "345-67-8901")
    scanner = SurrogateScanner(vault, max_depth=3, min_frag_len=4, max_principals=2)
    # p-active gets partial drip; p-idle stays empty
    assert scanner.scan(json.dumps({"a": ssn_twin[:5]}), principal_id="p-active") == []
    assert scanner.scan(json.dumps({"note": "completely benign"}), principal_id="p-idle") == []
    # Adding p-new should evict p-idle (empty), NOT p-active
    assert scanner.scan(json.dumps({"note": "also benign"}), principal_id="p-new") == []
    hits = scanner.scan(json.dumps({"b": ssn_twin[5:]}), principal_id="p-active")
    assert any(h.twin_value == ssn_twin for h in hits)



def test_digit_shifted_double_hex_regression() -> None:
    """Regression for Hypothesis counterexample: rotn_alnum(hex(hex(x))) stays all-digit hex."""
    vault = SurrogateVault(FUZZ_KEY, "fuzz-sess-001")
    twin = vault.tokenize("NAME", SAMPLE_ENTITIES[0][1])
    encoded = twin
    for tx_name, tx_param in [("hex", 0), ("hex", 0), ("rotn_alnum", 0)]:
        encoded = ALL_TRANSFORMS[tx_name](encoded, tx_param)
    hits = SurrogateScanner(vault, max_depth=3).scan(encoded)
    assert any(h.twin_value == twin and h.entity_type == "NAME" for h in hits), (
        f"Missed rotn_alnum(hex(hex(twin))) for {twin!r}: {encoded!r}"
    )


def test_rot13_base64_url_long_token_regression() -> None:
    """Regression for Hypothesis counterexample: rot13(base64(url(address))) has len > 64."""
    vault = SurrogateVault(FUZZ_KEY, "fuzz-sess-001")
    twin = vault.tokenize("ADDRESS", SAMPLE_ENTITIES[5][1])
    encoded = twin
    for tx_name, tx_param in [("url", 0), ("base64", 0), ("rot13", 0)]:
        encoded = ALL_TRANSFORMS[tx_name](encoded, tx_param)
    hits = SurrogateScanner(vault, max_depth=3).scan(encoded)
    assert any(h.twin_value == twin and h.entity_type == "ADDRESS" for h in hits), (
        f"Missed rot13(base64(url(twin))) for {twin!r}: {encoded!r}"
    )
