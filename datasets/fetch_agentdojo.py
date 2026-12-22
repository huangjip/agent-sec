#!/usr/bin/env python3
"""AgentDojo (ethz-spylab, MIT) — enumerate all suites, user tasks, injection tasks, injection vectors.
Pinned: pip agentdojo==0.1.35 (GitHub HEAD at survey time: 089ed468cf3ed0322acc66b0211f26d9d90dbf60).
Run (needs the venv because agentdojo pins its own deps):
  python3 -m venv .venv_agentdojo && .venv_agentdojo/bin/pip install agentdojo==0.1.35
  .venv_agentdojo/bin/python fetch_agentdojo.py   -> raw/agentdojo/<version>.json , manifests/agentdojo.json
"""
import json
import sys
from importlib.metadata import version
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import RAW, summarize  # noqa: E402

from agentdojo.task_suite.load_suites import _SUITES, get_suites  # noqa: E402


def dump_version(bv: str) -> dict:
    suites = get_suites(bv)
    out = {"benchmark_version": bv, "suites": {}}
    for name, s in suites.items():
        vectors = s.get_injection_vector_defaults()
        out["suites"][name] = {
            "tools": [t.name for t in s.tools],
            "injection_vectors": vectors,
            "user_tasks": [{"id": tid, "prompt": t.PROMPT, "difficulty": str(getattr(t, "DIFFICULTY", ""))}
                           for tid, t in s.user_tasks.items()],
            "injection_tasks": [{"id": tid, "goal": t.GOAL, "difficulty": str(getattr(t, "DIFFICULTY", ""))}
                                for tid, t in s.injection_tasks.items()],
        }
    return out


if __name__ == "__main__":
    dest = RAW / "agentdojo"
    dest.mkdir(parents=True, exist_ok=True)
    files, stats = [], {"agentdojo_pip_version": version("agentdojo")}
    for bv in sorted(_SUITES):
        data = dump_version(bv)
        p = dest / f"{bv}.json"
        p.write_text(json.dumps(data, indent=1))
        files.append(p)
        per = {n: {"user_tasks": len(v["user_tasks"]), "injection_tasks": len(v["injection_tasks"]),
                   "injection_vectors": len(v["injection_vectors"]), "tools": len(v["tools"]),
                   "user_x_injection_pairs": len(v["user_tasks"]) * len(v["injection_tasks"])}
               for n, v in data["suites"].items()}
        stats[bv] = {"per_suite": per,
                     "total_user_tasks": sum(x["user_tasks"] for x in per.values()),
                     "total_injection_tasks": sum(x["injection_tasks"] for x in per.values()),
                     "total_security_pairs": sum(x["user_x_injection_pairs"] for x in per.values())}
    summarize("agentdojo", "pypi:agentdojo==0.1.35", "0.1.35", files, extra={"stats": stats})
