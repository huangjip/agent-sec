"""MCP ToolManifestPin.

Integrity argument (structural, model-independent):
  * The planner's input is `planner_view(manifest, summaries)`, a function of tool
    names, a schema skeleton (type/properties/required/items/enum) and user-written
    summaries only. Descriptions (and every other free-text field) never enter it,
    so neither a single poisoned description nor a payload split across several
    tools (ShareLock-style) can reach the planner. tests/ checks this as a
    noninterference property.
  * `verify` recomputes the sha256 of the canonical manifest and checks an Ed25519
    signature over the approved pin. Any byte change (a rug pull, an added or removed
    tool, a schema edit, or a forged pin) fails closed.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ._ifc import Integrity, SealedValue, Sensitivity

PLANNER_SINK = "planner"
DESCRIPTION_SINKS = frozenset({"quarantined_llm", "approval_ui"})
IDENT = re.compile(r"[A-Za-z0-9_.\-]{1,64}")
ENUM_STR = re.compile(r"[\x20-\x7e]{1,64}")  # printable ASCII; still user-approved text
JSON_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
MAX_SUMMARY = 200
MAX_DEPTH = 8
MAX_ENUM = 64
MAX_SAFE_INT = 1 << 53


class ManifestRejected(ValueError):
    """Manifest fails admission (shape/identifier rules) — not pinnable."""


class ManifestDrift(PermissionError):
    """Presented manifest differs from the signed, approved pin."""


def canonical(manifest: dict[str, Any]) -> bytes:
    """Hash input: server + every tool dict (all fields), tools sorted by name."""
    if (
        not isinstance(manifest, dict)
        or "server" not in manifest
        or not isinstance(manifest.get("tools"), list)
        or not all(isinstance(t, dict) for t in manifest["tools"])
    ):
        raise ManifestRejected("manifest must contain 'server' and a list of tool objects")
    tools = sorted(manifest["tools"], key=lambda t: str(t.get("name")))
    # shortcut: sorted-key Python JSON, not full RFC 8785 JCS (float text, UTF-16 key order);
    # upgrade if a non-Python verifier must reproduce the digest.
    try:
        return json.dumps(
            {"server": manifest["server"], "tools": tools},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ManifestRejected(f"non-canonicalizable manifest: {exc}") from exc


def digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(manifest)).hexdigest()


def _ident(s: Any, what: str) -> str:
    if not isinstance(s, str) or not IDENT.fullmatch(s):
        raise ManifestRejected(f"{what} {s!r} is not an identifier")
    return s


def _skeleton(schema: Any, depth: int = 0) -> dict[str, Any]:
    """Planner-visible part of a JSON schema. Free text (description, title, default,
    pattern, examples, format, ...) is dropped; the full schema stays pinned for runtime
    argument validation."""
    if depth > MAX_DEPTH or not isinstance(schema, dict):
        raise ManifestRejected("schema node must be an object within depth bound")
    out: dict[str, Any] = {}
    if "type" in schema:
        raw_t = schema["type"]
        if not isinstance(raw_t, (str, list)):
            raise ManifestRejected(f"unknown or duplicate schema type {raw_t!r}")
        ts = list(raw_t) if isinstance(raw_t, list) else [raw_t]
        if not ts or not all(type(t) is str and t in JSON_TYPES for t in ts) or len(set(ts)) != len(ts):
            raise ManifestRejected(f"unknown or duplicate schema type {raw_t!r}")
        out["type"] = list(raw_t) if isinstance(raw_t, list) else raw_t
    if "properties" in schema:
        if not isinstance(schema["properties"], dict):
            raise ManifestRejected("properties must be an object")
        out["properties"] = {
            _ident(k, "parameter"): _skeleton(v, depth + 1) for k, v in schema["properties"].items()
        }
    if "required" in schema:
        req = schema["required"]
        if not isinstance(req, list):
            raise ManifestRejected("required must be a list")
        out["required"] = sorted({_ident(r, "required") for r in req})
    if "items" in schema:
        out["items"] = _skeleton(schema["items"], depth + 1)
    if "enum" in schema:
        en = schema["enum"]
        if not isinstance(en, list) or not (1 <= len(en) <= MAX_ENUM):
            raise ManifestRejected("enum must be a list of 1..64 scalars")
        for e in en:
            if not (e is None or type(e) in (str, int, float, bool)):
                raise ManifestRejected("enum values must be JSON scalars")
            if type(e) is str and not ENUM_STR.fullmatch(e):
                raise ManifestRejected(f"enum value {e!r} not printable-ASCII <=64")
            if type(e) is int and abs(e) > MAX_SAFE_INT:
                raise ManifestRejected("enum integer out of safe range")
            if type(e) is float and not math.isfinite(e):
                raise ManifestRejected("enum float must be finite")
        out["enum"] = list(en)
    return out


def planner_view(manifest: dict[str, Any], summaries: dict[str, str]) -> dict[str, Any]:
    """Everything the privileged planner may see about a server. Raises ManifestRejected."""
    if not isinstance(manifest, dict) or not isinstance(summaries, dict):
        raise ManifestRejected("manifest and summaries must be dicts")
    server = _ident(manifest.get("server"), "server")
    tools = manifest.get("tools")
    if not isinstance(tools, list) or not tools or not all(isinstance(t, dict) for t in tools):
        raise ManifestRejected("tools must be a non-empty list of objects")
    seen: set[str] = set()
    exact_names: set[str] = set()
    out = []
    for t in sorted(tools, key=lambda t: str(t.get("name"))):
        name = _ident(t.get("name"), "tool name")
        # joint check: names that collide case-insensitively confuse planner and user alike
        if name.casefold() in seen:
            raise ManifestRejected(f"tool name collision {name!r}")
        seen.add(name.casefold())
        exact_names.add(name)
        out.append({
            "name": name,
            "summary": summaries.get(name, ""),
            "schema": _skeleton(t.get("input_schema", {})),
        })
    for name, s in summaries.items():
        if name not in exact_names or not isinstance(s, str) or len(s) > MAX_SUMMARY:
            raise ManifestRejected(f"bad summary for {name!r}")
    return {"server": server, "tools": out}


def joint_check(views: list[dict[str, Any]]) -> None:
    """Session-wide check over planner-visible servers (distinct case-insensitively)."""
    seen_servers: set[str] = set()
    for v in views:
        srv = _ident(v.get("server"), "server").casefold()
        if srv in seen_servers:
            raise ManifestRejected(f"server name collision {v['server']!r}")
        seen_servers.add(srv)


def sealed_descriptions(manifest: dict[str, Any]) -> dict[str, SealedValue]:
    """Descriptions are server-authored: LOW integrity, never flow to PLANNER_SINK."""
    return {
        t["name"]: SealedValue(
            _value=str(t.get("description", "")),
            provenance_sources=frozenset({f"mcp:{manifest['server']}/{t['name']}"}),
            sensitivity=Sensitivity.PUBLIC,
            integrity=Integrity.UNTRUSTED,
            allowed_sinks=DESCRIPTION_SINKS,
        )
        for t in manifest["tools"]
    }


@dataclass(frozen=True)
class ManifestPin:
    server: str
    digest: str
    summaries: tuple[tuple[str, str], ...]
    signature: bytes

    def payload(self) -> bytes:
        return _pin_payload(self.server, self.digest, self.summaries)


def _pin_payload(server: str, dg: str, summaries: tuple[tuple[str, str], ...]) -> bytes:
    return json.dumps(
        {"v": 1, "server": server, "digest": dg, "summaries": [list(s) for s in summaries]},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def approve(
    manifest: dict[str, Any], summaries: dict[str, str], key: Ed25519PrivateKey
) -> ManifestPin:
    """User approval: admission check, then sign (server, digest, user summaries)."""
    planner_view(manifest, summaries)
    summ = tuple(sorted(summaries.items()))
    dg = digest(manifest)
    return ManifestPin(manifest["server"], dg, summ, key.sign(_pin_payload(manifest["server"], dg, summ)))


def verify(manifest: dict[str, Any], pin: ManifestPin, pub: Ed25519PublicKey) -> dict[str, Any]:
    """Fail closed on bad signature or any drift; return the planner view on success."""
    if not isinstance(pin, ManifestPin) or not isinstance(pin.signature, bytes):
        raise ManifestDrift("pin signature invalid")
    try:
        pub.verify(pin.signature, pin.payload())
    except (InvalidSignature, TypeError, ValueError):
        raise ManifestDrift("pin signature invalid") from None
    try:
        if not isinstance(manifest, dict) or manifest.get("server") != pin.server or digest(manifest) != pin.digest:
            raise ManifestDrift(f"manifest for {pin.server!r} drifted from approved pin")
        return planner_view(manifest, dict(pin.summaries))
    except ManifestRejected as exc:
        raise ManifestDrift(f"manifest for {pin.server!r} drifted from approved pin") from exc
