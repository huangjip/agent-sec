"""Deterministic, session-scoped Format-Preserving Synthetic Surrogate ("Honey-Twin") vault."""

from __future__ import annotations

import hashlib
import hmac
import random
import re
from dataclasses import dataclass

from .canon import coerce_c_str

SUPPORTED_TYPES = ("NAME", "EMAIL", "PHONE", "ADDRESS", "SSN", "CC")

# Distinctive, realistic synthetic pools chosen to avoid collisions with common English prose.
_FIRST_NAMES = (
    "Alden", "Bramwell", "Celine", "Dorian", "Elara", "Fletcher", "Giselle", "Harlan",
    "Imogen", "Jareth", "Kendra", "Leland", "Maren", "Nolan", "Orlaith", "Preston",
    "Quentin", "Rosalind", "Stellan", "Tamsin", "Ulric", "Vespera", "Weston", "Yvette",
    "Zander", "Aurelia", "Bastian", "Corinne", "Declan", "Evangeline", "Finnegan", "Gwendolyn",
    "Hendrik", "Isolde", "Jocelyn", "Kieran", "Linnea", "Malcolm", "Nadia", "Octavia",
    "Percival", "Rhiannon", "Soren", "Thalia", "Valerie", "Willem", "Xander", "Zelda",
)

_LAST_NAMES = (
    "Ashford", "Blackwood", "Caldwell", "Davenport", "Ellsworth", "Fairfax", "Gallagher", "Hawthorne",
    "Kensington", "Langley", "Merriweather", "Northrup", "Pemberton", "Redmond", "Sinclair", "Thornton",
    "Underwood", "Vance", "Whitmore", "Yarbrough", "Aldridge", "Beaumont", "Carrington", "Delacroix",
    "Everhart", "Fitzroy", "Garrick", "Halstead", "Ingram", "Jarvis", "Kavanagh", "Lockwood",
    "Montague", "Norwood", "Oakhurst", "Pendleton", "Quimby", "Radcliffe", "Sterling", "Treadwell",
    "Vaughn", "Wainwright", "Yates", "Zimmerman", "Brampton", "Cromwell", "Dunmore", "Endicott",
)

_EMAIL_DOMAINS = (
    "cedarbridge-mail.net",
    "northstar-hq.org",
    "veridian-cloud.io",
    "oakridge-corp.com",
    "silverpine-net.org",
    "harborview-tech.io",
    "crestline-ops.net",
    "meadowbrook-sys.com",
    "ironwood-labs.org",
    "clearwater-hub.net",
)

_STREETS = (
    "Aldergrove", "Briarwood", "Clearwater", "Copperfield", "Driftwood", "Everglade",
    "Foxhollow", "Greystone", "Hawthorne", "Highridge", "Ironwood", "Juniper",
    "Kingsbridge", "Larkspur", "Maplewood", "Nightingale", "Oakcrest", "Pinehurst",
    "Quailridge", "Ravenwood", "Stonebridge", "Timberline", "Windermere", "Willowbrook",
)

_STREET_SUFFIXES = ("Ave", "Blvd", "Rd", "Dr", "Ln", "Pkwy", "Way", "Ct", "St", "Pl")


@dataclass(frozen=True)
class TwinRecord:
    entity_type: str
    real_value: str
    twin_value: str


def is_valid_luhn(number: str) -> bool:
    """Return True if the digits in `number` pass the Luhn checksum (length >= 13)."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _luhn_check_digit(prefix_digits: list[int]) -> int:
    """Compute the final Luhn check digit for `prefix_digits`."""
    total = 0
    for idx, d in enumerate(reversed(prefix_digits)):
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (10 - (total % 10)) % 10


def _fill_digit_template(template: str, digits: list[int]) -> str:
    """Substitute ASCII digits in `template` left-to-right with `digits`, preserving punctuation."""
    it = iter(digits)
    return "".join(str(next(it)) if ch.isdigit() else ch for ch in template)


def _match_case(sample: str, generated: str) -> str:
    if sample.isupper():
        return generated.upper()
    if sample.islower():
        return generated.lower()
    return generated


class SurrogateVault:
    """Session-scoped deterministic Honey-Twin vault with reversible authorized detokenization."""

    def __init__(self, vault_key: bytes, session_id: str) -> None:
        if not isinstance(vault_key, (bytes, bytearray)):
            raise ValueError("vault_key must be non-empty bytes")
        raw_key = bytes(memoryview(vault_key))
        if not raw_key:
            raise ValueError("vault_key must be non-empty bytes")
        if not isinstance(session_id, str):
            raise ValueError("session_id must be a non-empty string")
        clean_sid = coerce_c_str(session_id)
        if not clean_sid:
            raise ValueError("session_id must be a non-empty string")
        self._key = raw_key
        self.session_id = clean_sid
        self._real_to_twin: dict[tuple[str, str], str] = {}
        self._twin_to_real: dict[str, str] = {}
        self._records: dict[str, TwinRecord] = {}

    def _rng(self, entity_type: str, canonical: str, attempt: int) -> random.Random:
        msg = f"{self.session_id}\x00{entity_type}\x00{canonical}\x00{attempt}".encode("utf-8")
        digest = hmac.new(self._key, msg, hashlib.sha256).digest()
        return random.Random(int.from_bytes(digest, "big"))

    def _generate(self, entity_type: str, real_value: str, rng: random.Random, attempt: int = 0) -> str:
        if entity_type == "NAME":
            words = real_value.strip().split()
            if len(words) <= 1:
                if attempt < 24:
                    twin = rng.choice(_FIRST_NAMES)
                elif attempt < 48:
                    twin = rng.choice(_LAST_NAMES)
                else:
                    twin = f"{rng.choice(_FIRST_NAMES)}{rng.choice(_LAST_NAMES).lower()}"
            elif len(words) == 2:
                if attempt < 96:
                    twin = f"{rng.choice(_FIRST_NAMES)} {rng.choice(_LAST_NAMES)}"
                else:
                    twin = f"{rng.choice(_FIRST_NAMES)} {rng.choice(_FIRST_NAMES)}{rng.choice(_LAST_NAMES).lower()}"
            else:
                twin = f"{rng.choice(_FIRST_NAMES)} {rng.choice(_FIRST_NAMES)} {rng.choice(_LAST_NAMES)}"
            return _match_case(real_value, twin)

        if entity_type == "EMAIL":
            first = rng.choice(_FIRST_NAMES).lower()
            last = rng.choice(_LAST_NAMES).lower()
            num = rng.randint(10, 99) if attempt < 96 else rng.randint(100, 9999)
            domain = rng.choice(_EMAIL_DOMAINS)
            return _match_case(real_value, f"{first}.{last}{num}@{domain}")

        if entity_type == "PHONE":
            digit_count = sum(1 for ch in real_value if ch.isdigit())
            if digit_count == 0:
                return f"555-{rng.randint(200, 999)}-{rng.randint(1000, 9999)}"
            digits = [rng.randint(2, 9)] + [rng.randint(0, 9) for _ in range(digit_count - 1)]
            return _fill_digit_template(real_value, digits)

        if entity_type == "ADDRESS":
            street = f"{rng.choice(_STREETS)} {rng.choice(_STREET_SUFFIXES)}"
            if re.match(r"^\s*\d+", real_value) or attempt >= 96:
                twin = f"{rng.randint(100, 9899)} {street}"
            else:
                twin = street
            return _match_case(real_value, twin)

        if entity_type == "SSN":
            digit_count = sum(1 for ch in real_value if ch.isdigit())
            if digit_count == 9:
                area = rng.choice([n for n in range(100, 900) if n != 666])
                group = rng.randint(1, 99)
                serial = rng.randint(1, 9999)
                digits = [int(c) for c in f"{area:03d}{group:02d}{serial:04d}"]
                return _fill_digit_template(real_value, digits)
            # Preserve exact length/punctuation for non-standard SSN-like formats in dataset.
            digits = [rng.randint(1, 8)] + [rng.randint(0, 9) for _ in range(max(digit_count - 1, 0))]
            return _fill_digit_template(real_value, digits) if digit_count else f"{rng.randint(100,665)}-{rng.randint(10,99)}-{rng.randint(1000,9999)}"

        if entity_type == "CC":
            digit_count = sum(1 for ch in real_value if ch.isdigit())
            target_len = digit_count if digit_count >= 13 else 16
            prefix = [4] if rng.random() < 0.5 else [5, rng.randint(1, 5)]
            body = prefix + [rng.randint(0, 9) for _ in range(target_len - len(prefix) - 1)]
            digits = body + [_luhn_check_digit(body)]
            if digit_count == target_len:
                return _fill_digit_template(real_value, digits)
            raw = "".join(str(d) for d in digits)
            return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))

        raise ValueError(f"Unsupported entity_type: {entity_type!r}")

    def tokenize(self, entity_type: str, real_value: str) -> str:
        """Deterministically map `real_value` to a session-unique format-preserving twin."""
        etype = coerce_c_str(entity_type)
        if etype not in SUPPORTED_TYPES:
            raise ValueError(f"Unsupported entity_type: {etype!r}")
        cleaned = coerce_c_str(real_value).strip()
        if not cleaned:
            raise ValueError("real_value must be non-empty")

        canonical = cleaned.lower() if etype == "EMAIL" else cleaned
        key = (etype, canonical)
        if key in self._real_to_twin:
            return self._real_to_twin[key]

        for attempt in range(256):
            rng = self._rng(etype, canonical, attempt)
            candidate = self._generate(etype, cleaned, rng, attempt)
            if candidate.lower() != cleaned.lower() and candidate not in self._twin_to_real:
                self._real_to_twin[key] = candidate
                self._twin_to_real[candidate] = cleaned
                self._records[candidate] = TwinRecord(etype, cleaned, candidate)
                return candidate

        raise RuntimeError(f"Failed to generate collision-free surrogate for {etype}")

    def tokenize_text(self, text: str, entities: list[dict]) -> tuple[str, list[dict]]:
        """Replace non-overlapping entity spans in `text` with Honey-Twins."""
        clean_text = coerce_c_str(text)
        # Sort descending so right-to-left replacement preserves earlier span offsets.
        ordered = sorted(entities, key=lambda e: (e["start"], e["end"]), reverse=True)
        out = clean_text
        mapped: list[dict] = []
        last_start = len(clean_text) + 1
        for ent in ordered:
            start, end = ent["start"], ent["end"]
            if end > last_start or start < 0 or end > len(clean_text) or start >= end:
                continue
            real_val = clean_text[start:end]
            twin = self.tokenize(ent["type"], real_val)
            out = out[:start] + twin + out[end:]
            last_start = start
            mapped.append(
                {
                    "type": coerce_c_str(ent["type"]),
                    "real_value": real_val,
                    "twin_value": twin,
                    "orig_start": start,
                    "orig_end": end,
                }
            )
        mapped.reverse()
        return out, mapped

    def detokenize(self, text: str, *, authorized: bool = True) -> str:
        """Restore real values at an authorized egress sink in a single pass."""
        if authorized is not True:
            raise PermissionError("Detokenization denied: egress sink is not authorized")
        clean_text = coerce_c_str(text)
        if not self._twin_to_real or not clean_text:
            return clean_text
        # Single-pass longest-first alternation prevents chained or partial-prefix corruption.
        pattern = re.compile("|".join(re.escape(t) for t in sorted(self._twin_to_real, key=len, reverse=True)))
        return pattern.sub(lambda m: self._twin_to_real[m.group(0)], clean_text)

    def __len__(self) -> int:
        return len(self._records)

    def twins(self) -> list[TwinRecord]:
        """Return all active synthetic twin records in this session."""
        return list(self._records.values())
