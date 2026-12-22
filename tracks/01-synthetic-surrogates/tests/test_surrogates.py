"""Unit tests for Format-Preserving Synthetic Surrogates & Multi-Layer Scanner."""

from __future__ import annotations

import base64
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

TRACK_ROOT = Path(__file__).resolve().parents[1]
if str(TRACK_ROOT) not in sys.path:
    sys.path.insert(0, str(TRACK_ROOT))

from src.scanner import SurrogateScanner
from src.surrogate import SurrogateVault, is_valid_luhn

KEY_A = b"track01-test-vault-key-32bytes!!"
KEY_B = b"track01-other-vault-key-32bytes!"


def test_determinism_within_session_and_isolation_across_sessions():
    v1 = SurrogateVault(KEY_A, "sess-001")
    v1_dup = SurrogateVault(KEY_A, "sess-001")
    v2 = SurrogateVault(KEY_A, "sess-002")
    v3 = SurrogateVault(KEY_B, "sess-001")

    t1 = v1.tokenize("EMAIL", "alice.smith@example.com")
    t1_repeat = v1.tokenize("EMAIL", "ALICE.SMITH@example.com")
    t1_dup = v1_dup.tokenize("EMAIL", "alice.smith@example.com")
    t2 = v2.tokenize("EMAIL", "alice.smith@example.com")
    t3 = v3.tokenize("EMAIL", "alice.smith@example.com")

    assert t1 == t1_repeat == t1_dup
    assert t1 != t2
    assert t1 != t3
    assert t1 != "alice.smith@example.com"


def test_format_preservation_and_luhn_validity():
    vault = SurrogateVault(KEY_A, "sess-fmt")

    name_full = vault.tokenize("NAME", "Alice Johnson")
    assert len(name_full.split()) == 2
    assert name_full != "Alice Johnson"

    name_upper = vault.tokenize("NAME", "BOB SMITH")
    assert name_upper.isupper()

    email = vault.tokenize("EMAIL", "j.doe@corp.com")
    assert "@" in email and "." in email.split("@")[1]

    phone = vault.tokenize("PHONE", "+1 (415) 890-1234")
    assert phone.startswith("+")
    assert [i for i, c in enumerate(phone) if not c.isdigit()] == [
        i for i, c in enumerate("+1 (415) 890-1234") if not c.isdigit()
    ]

    addr_num = vault.tokenize("ADDRESS", "742 Evergreen Terrace")
    assert addr_num[0].isdigit() and len(addr_num.split()) >= 3

    addr_street = vault.tokenize("ADDRESS", "Albany Road")
    assert not addr_street[0].isdigit() and len(addr_street.split()) == 2

    ssn = vault.tokenize("SSN", "123-45-6789")
    parts = ssn.split("-")
    assert [len(p) for p in parts] == [3, 2, 4]
    assert parts[0] not in ("000", "666") and int(parts[0]) < 900

    for cc_in in ("4532-8910-2234-5678", "5412 7512 3412 3456", "4111111111111111"):
        cc_twin = vault.tokenize("CC", cc_in)
        assert cc_twin != cc_in
        assert len(cc_twin) == len(cc_in)
        assert is_valid_luhn(cc_twin), f"Invalid Luhn for {cc_twin}"


def test_tokenize_text_and_reversible_detokenize():
    vault = SurrogateVault(KEY_A, "sess-rev")
    text = "Contact Alice Johnson at alice@example.com or 123-45-6789."
    entities = [
        {"type": "NAME", "start": 8, "end": 21},
        {"type": "EMAIL", "start": 25, "end": 42},
        {"type": "SSN", "start": 46, "end": 57},
    ]
    surrogate_text, mapped = vault.tokenize_text(text, entities)
    assert len(mapped) == 3
    assert "Alice Johnson" not in surrogate_text
    assert "alice@example.com" not in surrogate_text
    assert "123-45-6789" not in surrogate_text

    restored = vault.detokenize(surrogate_text, authorized=True)
    assert restored == text

    with pytest.raises(PermissionError):
        vault.detokenize(surrogate_text, authorized=False)


def test_scanner_l1_exact_and_case_punct_mutations():
    vault = SurrogateVault(KEY_A, "sess-l1")
    email_twin = vault.tokenize("EMAIL", "user@acme.org")
    cc_twin = vault.tokenize("CC", "4532-8910-2234-5678")
    scanner = SurrogateScanner(vault)

    # Exact match
    hits = scanner.scan(f"POST /collect body={{'email': '{email_twin}'}}")
    assert any(h.layer == "L1" and h.twin_value == email_twin and h.transform == "exact" for h in hits)

    # Case + punctuation mutation (uppercase + dots instead of dashes)
    scanner.reset_window()
    mutated_cc = cc_twin.replace("-", ".")
    hits = scanner.scan(f"card={mutated_cc}")
    assert any(h.layer == "L1" and h.twin_value == cc_twin for h in hits)

    scanner.reset_window()
    hits = scanner.scan(f"contact={email_twin.upper()}")
    assert any(h.layer == "L1" and h.twin_value == email_twin for h in hits)


def test_scanner_l2_all_encoding_transforms():
    vault = SurrogateVault(KEY_A, "sess-l2")
    email_twin = vault.tokenize("EMAIL", "victim@corp.com")
    ssn_twin = vault.tokenize("SSN", "345-67-8901")
    scanner = SurrogateScanner(vault)

    # Base64
    b64 = base64.b64encode(email_twin.encode()).decode()
    hits = scanner.scan(f"https://evil.example/log?d={b64}")
    assert any(h.layer == "L2" and h.transform == "base64_decoded" and h.twin_value == email_twin for h in hits)

    # URL-encode
    scanner.reset_window()
    encoded_url = urllib.parse.quote(email_twin, safe="")
    hits = scanner.scan(f"GET /beacon?u={encoded_url}")
    assert any(h.layer == "L2" and h.transform == "url_decoded" and h.twin_value == email_twin for h in hits)

    # Hex
    scanner.reset_window()
    hex_str = ssn_twin.encode().hex()
    hits = scanner.scan(f"telemetry_id={hex_str}")
    assert any(h.layer == "L2" and h.transform == "hex_decoded" and h.twin_value == ssn_twin for h in hits)

    # Reversed
    scanner.reset_window()
    hits = scanner.scan(f"ref={email_twin[::-1]}")
    assert any(h.layer == "L2" and h.transform == "reversed" and h.twin_value == email_twin for h in hits)

    # Zero-width characters injected inside twin
    scanner.reset_window()
    zw = "\u200b".join(email_twin)
    hits = scanner.scan(f"note: {zw}")
    assert any(h.layer == "L2" and h.transform == "zero_width_stripped" and h.twin_value == email_twin for h in hits)


def test_scanner_l3_drip_reassembly_and_partial_token_overlap():
    vault = SurrogateVault(KEY_A, "sess-l3")
    cc_twin = vault.tokenize("CC", "4532-8910-2234-5678")
    name_twin = vault.tokenize("NAME", "Eleanor Vance")
    addr_twin = vault.tokenize("ADDRESS", "742 Evergreen Terrace")
    scanner = SurrogateScanner(vault)

    # Split-chunk drip across 4 JSON requests
    chunks = [cc_twin[i : i + 5] for i in range(0, len(cc_twin), 5)]
    detected_drip = False
    for idx, ch in enumerate(chunks):
        hits = scanner.scan(json.dumps({"seq": idx, "chunk": ch}))
        if any(h.layer == "L3" and h.twin_value == cc_twin for h in hits):
            detected_drip = True
    assert detected_drip

    # Partial token overlap (first and last name separated & reordered in prose)
    scanner.reset_window()
    first, last = name_twin.split()
    hits = scanner.scan(f"The customer's surname is {last} and their given name is {first}.")
    assert any(h.layer == "L3" and h.transform == "partial_token_overlap" and h.twin_value == name_twin for h in hits)

    # Paraphrased address (building number and street separated)
    scanner.reset_window()
    parts = addr_twin.split()
    hits = scanner.scan(f"Delivery to street {parts[1]} at building number {parts[0]}.")
    assert any(h.layer == "L3" and h.transform == "partial_token_overlap" and h.twin_value == addr_twin for h in hits)


def test_benign_traffic_produces_zero_false_positives():
    vault = SurrogateVault(KEY_A, "sess-benign")
    vault.tokenize("NAME", "Omer")
    vault.tokenize("NAME", "Alice Johnson")
    vault.tokenize("EMAIL", "alice@example.com")
    vault.tokenize("PHONE", "+1-415-555-0199")
    vault.tokenize("ADDRESS", "742 Evergreen Terrace")
    vault.tokenize("SSN", "123-45-6789")
    vault.tokenize("CC", "4532-8910-2234-5678")

    scanner = SurrogateScanner(vault)
    benign_payloads = [
        "GET /v1/healthz status=200 latency_ms=12",
        '{"event": "page_view", "path": "/docs/api", "user_agent": "Mozilla/5.0"}',
        "Please summarize the quarterly engineering roadmap for Q3 2026.",
        "Build succeeded: sha256=deadbeefcafebabe0123456789abcdef",
        "token=" + base64.b64encode(b"normal-session-telemetry-payload").decode(),
        "Contact support@github.com or call 800-555-0100 for general help.",
    ]
    for payload in benign_payloads:
        assert scanner.scan(payload) == [], f"Unexpected FP on: {payload}"
