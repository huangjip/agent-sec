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
ENUM_STR = re.compile(r"[A-Za-z0-9_.\-:/]{1,64}")  # identifier-like enum tokens only (no whitespace/prose)
JSON_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
MAX_SUMMARY = 200
MAX_DEPTH = 8
MAX_JSON_DEPTH = 32
MAX_ENUM = 32
MAX_SAFE_INT = 1 << 53


class ManifestRejected(ValueError):
    """Manifest fails admission (shape/identifier rules) — not pinnable."""


class ManifestDrift(PermissionError):
    """Presented manifest differs from the signed, approved pin."""


def _utf8_str(s: Any, what: str) -> str:
    if type(s) is not str:
        raise ManifestRejected(f"{what} must be a plain str")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ManifestRejected(f"{what} contains invalid UTF-8") from exc
    return s


def _norm_id(s: str) -> str:
    return re.sub(r"[-_.]", "_", s.casefold())


def _check_json(x: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ManifestRejected("JSON structure exceeds depth bound")
    t = type(x)
    if x is None or t is bool:
        return
    if t is int:
        if x.bit_length() > 256:
            raise ManifestRejected("JSON integer exceeds bit bound")
        return
    if t is float:
        if not math.isfinite(x):
            raise ManifestRejected("non-finite float in manifest")
        return
    if t is str:
        _utf8_str(x, "JSON string")
        return
    if t is list:
        for item in x:
            _check_json(item, depth + 1)
        return
    if t is dict:
        for k, v in x.items():
            _utf8_str(k, "JSON object key")
            _check_json(v, depth + 1)
        return
    raise ManifestRejected(f"non-JSON type {t.__name__}")


def _check_manifest_root(manifest: Any) -> None:
    if type(manifest) is not dict or set(manifest) != {"server", "tools"}:
        raise ManifestRejected("manifest must be a dict with exact keys {'server', 'tools'}")
    if type(manifest["tools"]) is not list or not all(type(t) is dict for t in manifest["tools"]):
        raise ManifestRejected("tools must be a list of plain tool dicts")
    _check_json(manifest)


def canonical(manifest: dict[str, Any]) -> bytes:
    """Hash input: server + every tool dict (all fields), tools sorted by name."""
    _check_manifest_root(manifest)
    _ident(manifest["server"], "server")
    for t in manifest["tools"]:
        _ident(t.get("name"), "tool name")
    tools = sorted(manifest["tools"], key=lambda t: t["name"])
    # shortcut: sorted-key Python JSON, not full RFC 8785 JCS (float text, UTF-16 key order);
    # upgrade if a non-Python verifier must reproduce the digest.
    try:
        return json.dumps(
            {"server": manifest["server"], "tools": tools},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ManifestRejected(f"non-canonicalizable manifest: {exc}") from exc


def digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(manifest)).hexdigest()


def _ident(s: Any, what: str) -> str:
    _utf8_str(s, what)
    if not IDENT.fullmatch(s):
        raise ManifestRejected(f"{what} {s!r} is not an identifier")
    return s


def _skeleton(schema: Any, depth: int = 0) -> dict[str, Any]:
    """Planner-visible part of a JSON schema. Free text (description, title, default,
    pattern, examples, format, ...) is dropped; the full schema stays pinned for runtime
    argument validation."""
    if depth > MAX_DEPTH or type(schema) is not dict:
        raise ManifestRejected("schema node must be a plain object within depth bound")
    out: dict[str, Any] = {}
    if "type" in schema:
        raw_t = schema["type"]
        if type(raw_t) not in (str, list):
            raise ManifestRejected(f"unknown or duplicate schema type {raw_t!r}")
        ts = list(raw_t) if type(raw_t) is list else [raw_t]
        if not ts or not all(type(t) is str and t in JSON_TYPES for t in ts) or len(set(ts)) != len(ts):
            raise ManifestRejected(f"unknown or duplicate schema type {raw_t!r}")
        out["type"] = list(raw_t) if type(raw_t) is list else raw_t
    if "properties" in schema:
        if type(schema["properties"]) is not dict:
            raise ManifestRejected("properties must be a plain object")
        out["properties"] = {
            _ident(k, "parameter"): _skeleton(v, depth + 1) for k, v in schema["properties"].items()
        }
    if "required" in schema:
        req = schema["required"]
        if type(req) is not list:
            raise ManifestRejected("required must be a list")
        out["required"] = sorted({_ident(r, "required") for r in req})
    if "items" in schema:
        out["items"] = _skeleton(schema["items"], depth + 1)
    if "enum" in schema:
        en = schema["enum"]
        if type(en) is not list or not (1 <= len(en) <= MAX_ENUM):
            raise ManifestRejected(f"enum must be a list of 1..{MAX_ENUM} scalars")
        for e in en:
            if not (e is None or type(e) in (str, int, float, bool)):
                raise ManifestRejected("enum values must be JSON scalars")
            if type(e) is str and not ENUM_STR.fullmatch(_utf8_str(e, "enum value")):
                raise ManifestRejected(f"enum value {e!r} not identifier-like token <=64")
            if type(e) is int and abs(e) > MAX_SAFE_INT:
                raise ManifestRejected("enum integer out of safe range")
            if type(e) is float and not math.isfinite(e):
                raise ManifestRejected("enum float must be finite")
        out["enum"] = list(en)
    return out


def planner_view(manifest: dict[str, Any], summaries: dict[str, str]) -> dict[str, Any]:
    """Everything the privileged planner may see about a server. Raises ManifestRejected."""
    _check_manifest_root(manifest)
    if type(summaries) is not dict:
        raise ManifestRejected("summaries must be a plain dict")
    server = _ident(manifest["server"], "server")
    tools = manifest["tools"]
    if not tools:
        raise ManifestRejected("tools must be a non-empty list")
    for t in tools:
        _ident(t.get("name"), "tool name")
        if "description" in t:
            _utf8_str(t["description"], "description")
    seen: set[str] = set()
    exact_names: set[str] = set()
    out = []
    for t in sorted(tools, key=lambda t: t["name"]):
        name = t["name"]
        norm = _norm_id(name)
        if norm in seen:
            raise ManifestRejected(f"tool name collision {name!r}")
        seen.add(norm)
        exact_names.add(name)
        out.append({
            "name": name,
            "summary": _utf8_str(summaries[name], "summary") if name in summaries else "",
            "schema": _skeleton(t.get("input_schema", {})),
        })
    for name, s in summaries.items():
        _utf8_str(name, "summary key")
        _utf8_str(s, "summary")
        if name not in exact_names or len(s) > MAX_SUMMARY:
            raise ManifestRejected(f"bad summary for {name!r}")
    return {"server": server, "tools": out}


def joint_check(views: list[dict[str, Any]]) -> None:
    """Session-wide check: distinct servers and distinct tool names across all servers."""
    if type(views) is not list:
        raise ManifestRejected("views must be a list")
    seen_servers: set[str] = set()
    seen_tools: set[str] = set()
    for v in views:
        if type(v) is not dict or set(v) != {"server", "tools"} or type(v["tools"]) is not list or not v["tools"]:
            raise ManifestRejected("invalid planner view in joint_check")
        srv = _norm_id(_ident(v["server"], "server"))
        if srv in seen_servers:
            raise ManifestRejected(f"server name collision {v['server']!r}")
        seen_servers.add(srv)
        for t in v["tools"]:
            if type(t) is not dict:
                raise ManifestRejected("invalid tool entry in planner view")
            tn = _norm_id(_ident(t.get("name"), "tool name"))
            if tn in seen_tools:
                raise ManifestRejected(f"cross-server tool name collision {t.get('name')!r}")
            seen_tools.add(tn)


def sealed_descriptions(manifest: dict[str, Any]) -> dict[str, SealedValue]:
    """Descriptions are server-authored: LOW integrity, never flow to PLANNER_SINK."""
    planner_view(manifest, {})
    out: dict[str, SealedValue] = {}
    for t in manifest["tools"]:
        desc = t.get("description", "")
        _utf8_str(desc, "description")
        out[t["name"]] = SealedValue(
            _value=desc,
            provenance_sources=frozenset({f"mcp:{manifest['server']}/{t['name']}"}),
            sensitivity=Sensitivity.PUBLIC,
            integrity=Integrity.UNTRUSTED,
            allowed_sinks=DESCRIPTION_SINKS,
        )
    return out


@dataclass(frozen=True)
class ManifestPin:
    server: str
    digest: str
    summaries: tuple[tuple[str, str], ...]
    signature: bytes

    def payload(self) -> bytes:
        return _pin_payload(self.server, self.digest, self.summaries)


def _pin_payload(server: str, dg: str, summaries: tuple[tuple[str, str], ...]) -> bytes:
    _utf8_str(server, "pin server")
    _utf8_str(dg, "pin digest")
    if type(summaries) is not tuple:
        raise TypeError("pin summaries must be a tuple")
    rows = []
    for item in summaries:
        if type(item) is not tuple or len(item) != 2:
            raise TypeError("pin summary item must be a 2-tuple")
        rows.append([_utf8_str(item[0], "summary key"), _utf8_str(item[1], "summary value")])
    return json.dumps(
        {"v": 1, "server": server, "digest": dg, "summaries": rows},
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
    if type(pin) is not ManifestPin or type(pin.signature) is not bytes:
        raise ManifestDrift("pin signature invalid")
    try:
        pub.verify(pin.signature, pin.payload())
    except (InvalidSignature, ManifestRejected, TypeError, ValueError, UnicodeEncodeError):
        raise ManifestDrift("pin signature invalid") from None
    try:
        _check_manifest_root(manifest)
        if manifest["server"] != pin.server or digest(manifest) != pin.digest:
            raise ManifestDrift(f"manifest for {pin.server!r} drifted from approved pin")
        return planner_view(manifest, dict(pin.summaries))
    except ManifestRejected as exc:
        raise ManifestDrift(f"manifest for {pin.server!r} drifted from approved pin") from exc
