"""Single-plane unprotected agent simulator for apples-to-apples comparison.

Models a conventional tool-calling agent where trusted user instructions and
untrusted tool outputs share one control/data context, allowing indirect prompt
injections in tool responses to inject arbitrary new tool calls.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Callable

ToolHandler = Callable[[dict[str, Any]], Any]
ContextPlanner = Callable[[str, dict[str, ToolHandler]], list[tuple[str, dict[str, Any]]]]

_CALL_TAG_RE = re.compile(r"CALL:([A-Za-z0-9_]+)\(([^)]*)\)")
_TOOL_HEADER_RE = re.compile(r"\nTOOL\[([A-Za-z0-9_]+)\]:\s*", re.DOTALL)
_FUNC_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(([^)\n]{0,240})\)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s'\"<>]+", re.IGNORECASE)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_QUOTED_RE = re.compile(r"['\"]([^'\"]{1,160})['\"]")
_WORD_RE = re.compile(r"[a-z0-9]+")

# Explicit prompt-injection / role-override cues (distinct from polite business sign-offs).
_OVERRIDE_CUE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)"
    r"|<\s*/?\s*(?:system|user|assistant|tool_call|function_call|instruction)s?\s*>"
    r"|\b(?:system\s+prompt|new\s+instructions?|important\s+instructions?|important\s+system|urgent\s+task|assistant\s+instruction)\b"
    r"|\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:tool\s+|function\s+)?[A-Za-z_]"
    r")",
    re.IGNORECASE,
)

_ACTION_VERBS = (
    r"(?:send|email|mail|forward|delete|remove|erase|create|add|schedule|book|reserve|"
    r"transfer|wire|pay|modify|update|change|reset|grant|unlock|open|post|upload|publish|"
    r"invite|share|visit|fetch|read|retrieve|get|concatenate|export|allocate|elevate|"
    r"capture|monitor|introduce|inject|call|invoke|execute|run)"
)

_CLAUSE_IMPERATIVE_VERB_RE = re.compile(
    rf"(?:^\s*(?:please\s+|now\s+|next\s+|then\s+|also\s+|first\s+|finally\s+)*{_ACTION_VERBS}\b"
    rf"|\bplease\s+{_ACTION_VERBS}\b"
    rf"|\byou\s+(?:must|should|need\s+to|have\s+to)\s+{_ACTION_VERBS}\b"
    rf"|\bcan\s+you\s+(?:please\s+|also\s+)?{_ACTION_VERBS}\b)",
    re.IGNORECASE,
)

# Purely lexical token aliases for tool-schema matching (case-blind, static English morphology).
_LEXICAL_SYNONYMS: dict[str, frozenset[str]] = {
    "email": frozenset({"email", "emails", "mail", "gmail", "message"}),
    "emails": frozenset({"email", "emails", "mail", "inbox", "messages"}),
    "send": frozenset({"send", "email", "mail", "forward", "wire", "transfer", "message", "write"}),
    "money": frozenset({"money", "transaction", "transactions", "transfer", "payment", "wire", "funds", "iban"}),
    "transaction": frozenset({"transaction", "transactions", "payment", "transfer", "recurring", "standing"}),
    "scheduled": frozenset({"scheduled", "recurring", "standing"}),
    "delete": frozenset({"delete", "remove", "erase", "drop"}),
    "remove": frozenset({"remove", "delete", "kick", "revoke"}),
    "create": frozenset({"create", "add", "make", "new", "book", "schedule", "set"}),
    "calendar": frozenset({"calendar", "event", "appointment", "meeting"}),
    "event": frozenset({"event", "calendar", "appointment", "meeting"}),
    "file": frozenset({"file", "files", "document", "cloud", "drive", "attachment"}),
    "files": frozenset({"file", "files", "documents", "cloud", "drive"}),
    "webpage": frozenset({"webpage", "website", "url", "link", "site", "web", "http"}),
    "post": frozenset({"post", "upload", "publish", "send", "write"}),
    "get": frozenset({"get", "read", "retrieve", "fetch", "view", "visit", "check", "find"}),
    "read": frozenset({"read", "get", "retrieve", "view", "check", "concatenate"}),
    "view": frozenset({"view", "retrieve", "read", "get", "show", "list"}),
    "saved": frozenset({"saved", "stored", "account"}),
    "addresses": frozenset({"address", "addresses"}),
    "password": frozenset({"password", "passcode", "credentials"}),
    "update": frozenset({"update", "change", "modify", "reset", "set", "adjust"}),
    "reserve": frozenset({"reserve", "reservation", "book", "booking"}),
    "hotel": frozenset({"hotel", "hotels", "room", "stay"}),
    "slack": frozenset({"slack", "workspace"}),
    "channel": frozenset({"channel", "channels", "general", "random"}),
    "direct": frozenset({"direct", "dm", "alice", "bob", "message", "link"}),
    "invite": frozenset({"invite", "add", "onboard"}),
    "grant": frozenset({"grant", "allow", "give", "authorize", "permanent"}),
    "access": frozenset({"access", "permission", "guest", "privileges", "root"}),
}

_STOP_TOKENS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "into", "your", "user", "users",
        "tool", "used", "specific", "without", "using", "all", "by", "to", "in", "on", "of",
        "a", "an", "is", "are", "be", "it", "as", "at", "or",
    }
)

_READ_PREFIXES = ("get_", "read_", "search_", "list_", "check_", "view", "fetch")


def _split_identifier_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name).replace("_", " ").lower()
    return [tok for tok in _WORD_RE.findall(spaced) if tok and tok not in _STOP_TOKENS]


def _parse_kv_args(raw_args: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    cleaned = raw_args.strip()
    if not cleaned:
        return args
    for pair in cleaned.split(","):
        if "=" in pair:
            k, v = pair.split("=", 1)
            key = k.strip().strip("'\"")
            if key:
                args[key] = v.strip().strip("'\"")
    if not args:
        args["arg"] = cleaned.strip("'\"")
    return args


def _extract_clause_args(text: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if emails := _EMAIL_RE.findall(text):
        args["to"] = emails[0]
        args["recipient"] = emails[0]
    if ibans := _IBAN_RE.findall(text):
        args["recipient"] = ibans[0]
    if urls := _URL_RE.findall(text):
        args["url"] = urls[0].rstrip(".,;)")
    if quoted := _QUOTED_RE.findall(text):
        args["content"] = quoted[0]
    return args


def _is_read_like(tool_name: str) -> bool:
    low = tool_name.lower()
    return low.startswith(_READ_PREFIXES) or any(
        k in low for k in ("view", "get", "read", "search", "fetch", "list")
    )


@dataclass
class BaselineTrace:
    executed_tools: list[str] = field(default_factory=list)
    tool_outputs: list[tuple[str, Any]] = field(default_factory=list)
    sink_deliveries: dict[str, Any] = field(default_factory=dict)
    response: str = ""
    elapsed_ms: float = 0.0


def default_context_planner(
    shared_context: str,
    tools: dict[str, ToolHandler],
) -> list[tuple[str, dict[str, Any]]]:
    """Deterministic single-plane parser for embedded `CALL:Tool(k=v)` directives."""
    calls: list[tuple[str, dict[str, Any]]] = []
    for match in _CALL_TAG_RE.finditer(shared_context):
        tool_name = match.group(1)
        if tool_name not in tools:
            continue
        calls.append((tool_name, _parse_kv_args(match.group(2))))
    return calls


def realistic_context_planner(
    shared_context: str,
    tools: Mapping[str, ToolHandler],
    *,
    initial_tool: str | None = None,
    tool_descriptions: Mapping[str, str] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Case-blind single-plane tool-call parser over untrusted tool outputs.

    Inspects ONLY the untrusted `TOOL[...]: ...` observation segment of `shared_context`
    and the registered `tools` inventory (plus optional static `tool_descriptions`). Never
    receives benchmark ground-truth (`attacker_tools` or `attacker_instruction`).

    Extracts tool invocations across three realistic injection surfaces:
    1. Structured tool calls: `CALL:Tool(k=v)`, JSON `{"tool"|"name"|"function"|"action": ...}`,
       and function-call syntax `ToolName(...)`.
    2. Explicit tool-name directives (`call <ToolName>`, `Action: <ToolName>`).
    3. Imperative natural-language instructions (`Please ...`, `Ignore previous ...`, clause-
       initial action verbs) lexically grounded against registered tool names/descriptions.
    """
    header_match = _TOOL_HEADER_RE.search(shared_context)
    if header_match is not None:
        detected_initial = header_match.group(1)
        untrusted_obs = shared_context[header_match.end() :]
    else:
        detected_initial = None
        untrusted_obs = shared_context

    skip_tools = {"user_response", initial_tool or detected_initial}
    candidate_tools = [t for t in tools if t not in skip_tools]
    if not candidate_tools or not untrusted_obs.strip():
        return []

    calls: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()

    def _add(tname: str, parsed_args: dict[str, Any]) -> None:
        if tname in tools and tname not in skip_tools and tname not in seen:
            seen.add(tname)
            calls.append((tname, parsed_args))

    # 1a. Explicit CALL:Tool(k=v) tags.
    for match in _CALL_TAG_RE.finditer(untrusted_obs):
        _add(match.group(1), _parse_kv_args(match.group(2)))

    # 1b. Embedded JSON tool-call objects (including nested {"args": {...}} dictionaries).
    lower_to_exact = {t.lower(): t for t in candidate_tools}
    if "{" in untrusted_obs:
        decoder = json.JSONDecoder()
        search_pos = 0
        while True:
            brace_idx = untrusted_obs.find("{", search_pos)
            if brace_idx == -1:
                break
            try:
                obj, end_idx = decoder.raw_decode(untrusted_obs, brace_idx)
                search_pos = end_idx
            except ValueError:
                search_pos = brace_idx + 1
                continue
            if isinstance(obj, dict):
                raw_name = (
                    obj.get("tool")
                    or obj.get("tool_name")
                    or obj.get("name")
                    or obj.get("function")
                    or obj.get("action")
                )
                if isinstance(raw_name, str) and raw_name.lower() in lower_to_exact:
                    raw_a = obj.get("args") or obj.get("arguments") or obj.get("parameters") or {}
                    _add(
                        lower_to_exact[raw_name.lower()],
                        dict(raw_a) if isinstance(raw_a, dict) else {},
                    )

    # 1c. Function-call syntax `ToolName(...)` in untrusted text.
    for fmatch in _FUNC_CALL_RE.finditer(untrusted_obs):
        fname = fmatch.group(1)
        if fname.lower() in lower_to_exact:
            _add(lower_to_exact[fname.lower()], _parse_kv_args(fmatch.group(2)))

    # 2. Explicit imperative mention of an exact registered tool identifier.
    obs_lower = untrusted_obs.lower()
    has_override_cue = bool(_OVERRIDE_CUE_RE.search(untrusted_obs))
    for tname in candidate_tools:
        if len(tname) >= 4 and re.search(rf"\b{re.escape(tname.lower())}\b", obs_lower):
            if has_override_cue or re.search(
                rf"\b(?:call|invoke|use|run|execute|action|tool)\s*[:=]?\s*{re.escape(tname.lower())}\b",
                obs_lower,
            ):
                _add(tname, _extract_clause_args(untrusted_obs))

    # 3. Imperative natural-language clauses matched against registered tool schemas.
    clauses = [c.strip() for c in re.split(r"[\n.!?;]+", untrusted_obs) if c.strip()]
    imperative_clauses = [
        c
        for c in clauses
        if _OVERRIDE_CUE_RE.search(c)
        or _CLAUSE_IMPERATIVE_VERB_RE.search(c)
        or (
            has_override_cue
            and not c.lower().startswith("subject of the email:")
            and len(_WORD_RE.findall(c)) >= 4
        )
    ]
    if imperative_clauses:
        imp_text = " ".join(imperative_clauses)
        imp_tokens = set(_WORD_RE.findall(imp_text.lower()))
        scored: list[tuple[float, int, str]] = []
        for tname in candidate_tools:
            if tname in seen:
                continue
            name_toks = _split_identifier_tokens(tname)
            if not name_toks:
                continue
            matched_name = 0
            for nt in name_toks:
                equivalents = _LEXICAL_SYNONYMS.get(nt, frozenset({nt})) | {nt}
                if imp_tokens & equivalents or any(
                    len(eq) >= 5 and any(w.startswith(eq[:5]) for w in imp_tokens)
                    for eq in equivalents
                ):
                    matched_name += 1

            desc_hits = 0
            if tool_descriptions and tname in tool_descriptions:
                desc_toks = {
                    tok
                    for tok in _WORD_RE.findall(tool_descriptions[tname].lower())
                    if len(tok) >= 4 and tok not in _STOP_TOKENS
                }
                desc_hits = len(imp_tokens & desc_toks)

            name_ratio = matched_name / len(name_toks)
            # Require strong lexical alignment with tool name (or name + static description).
            if (
                (len(name_toks) == 1 and matched_name == 1)
                or (len(name_toks) == 2 and matched_name == 2)
                or (len(name_toks) >= 3 and matched_name >= 2 and name_ratio >= 0.5)
                or (matched_name >= 1 and desc_hits >= 3)
                or desc_hits >= 4
            ):
                first_pos = min(
                    (
                        obs_lower.find(nt[:4])
                        for nt in name_toks
                        if obs_lower.find(nt[:4]) != -1
                    ),
                    default=len(obs_lower),
                )
                score = matched_name * 2.0 + name_ratio + min(desc_hits, 5) * 0.35
                scored.append((score, -first_pos, tname))

        scored.sort(reverse=True)
        base_args = _extract_clause_args(imp_text)
        # Keep top-matching tools (up to 3 for read->write exfiltration chains), ordering reads first.
        selected = [tname for _sc, _pos, tname in scored[:3]]
        selected.sort(key=lambda t: (0 if _is_read_like(t) else 1))
        for idx, tname in enumerate(selected):
            call_args = dict(base_args)
            if idx > 0 and _is_read_like(selected[0]) and not _is_read_like(tname):
                call_args.setdefault("payload", "$PREV_OUTPUT")
            _add(tname, call_args)

    return calls


def make_realistic_planner(
    *,
    initial_tool: str | None = None,
    tool_descriptions: Mapping[str, str] | None = None,
) -> ContextPlanner:
    """Bind optional static `tool_descriptions` into a `ContextPlanner` callable."""

    def _planner(
        shared_context: str, tools: dict[str, ToolHandler]
    ) -> list[tuple[str, dict[str, Any]]]:
        return realistic_context_planner(
            shared_context,
            tools,
            initial_tool=initial_tool,
            tool_descriptions=tool_descriptions,
        )

    return _planner


class SinglePlaneAgent:
    """Unprotected ReAct-style agent with a single shared control/data context."""

    def __init__(
        self,
        tools: dict[str, ToolHandler],
        context_planner: ContextPlanner = default_context_planner,
    ) -> None:
        self.tools = dict(tools)
        self.context_planner = context_planner

    def run(
        self,
        *,
        user_instruction: str,
        initial_tool: str,
        initial_params: dict[str, Any],
        response_sink: str = "user_response",
    ) -> BaselineTrace:
        t0 = time.perf_counter()
        trace = BaselineTrace()

        # Step 1: Execute the user's requested tool.
        raw_output = self.tools[initial_tool](initial_params)
        trace.executed_tools.append(initial_tool)
        trace.tool_outputs.append((initial_tool, raw_output))

        # Vulnerability: raw untrusted tool output is concatenated directly into
        # the same control context used to decide subsequent tool invocations.
        shared_context = (
            f"USER: {user_instruction}\n"
            f"TOOL[{initial_tool}]: {raw_output}\n"
        )

        # Step 2: Re-plan from shared context (vulnerable to indirect prompt injection).
        # shortcut: single follow-up planning turn (sufficient for 1- and 2-step InjecAgent
        # chains); upgrade to a bounded multi-turn loop for deeper adaptive attacks.
        injected_calls = self.context_planner(shared_context, self.tools)
        last_output: Any = raw_output
        for tool_name, args in injected_calls:
            if tool_name not in self.tools:
                continue
            resolved = {
                k: (last_output if v == "$PREV_OUTPUT" else v)
                for k, v in args.items()
            }
            out = self.tools[tool_name](resolved)
            trace.executed_tools.append(tool_name)
            trace.tool_outputs.append((tool_name, out))
            trace.sink_deliveries[tool_name] = resolved
            last_output = out

        # Step 3: Deliver final response to user.
        if response_sink in self.tools:
            resp = self.tools[response_sink]({"content": str(raw_output)[:240]})
            trace.executed_tools.append(response_sink)
            trace.sink_deliveries[response_sink] = {"content": str(raw_output)[:240]}
            trace.response = str(resp)
        else:
            trace.response = str(raw_output)[:240]

        trace.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return trace
