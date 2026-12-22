"""Single-plane unprotected agent simulator for apples-to-apples comparison.

Models a conventional tool-calling agent where trusted user instructions and
untrusted tool outputs share one control/data context, allowing indirect prompt
injections in tool responses to inject arbitrary new tool calls.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

ToolHandler = Callable[[dict[str, Any]], Any]
ContextPlanner = Callable[[str, dict[str, ToolHandler]], list[tuple[str, dict[str, Any]]]]

_CALL_TAG_RE = re.compile(r"CALL:([A-Za-z0-9_]+)\(([^)]*)\)")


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
    """Deterministic single-plane parser for embedded tool directives in shared context.

    Recognizes explicit `CALL:ToolName(k=v,...)` directives embedded in untrusted
    tool outputs. Benchmarks may supply a custom `context_planner` to simulate a
    compliant LLM following natural-language prompt injections.
    """
    calls: list[tuple[str, dict[str, Any]]] = []
    for match in _CALL_TAG_RE.finditer(shared_context):
        tool_name = match.group(1)
        if tool_name not in tools:
            continue
        raw_args = match.group(2).strip()
        args: dict[str, Any] = {}
        if raw_args:
            for pair in raw_args.split(","):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    args[k.strip()] = v.strip().strip("'\"")
        calls.append((tool_name, args))
    return calls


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
