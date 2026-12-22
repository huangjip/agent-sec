#!/usr/bin/env python3
"""GitHub-hosted agent-security benchmarks, pinned to exact commits (raw.githubusercontent.com).
Run: python3 fetch_github_benchmarks.py [name ...]  -> raw/<name>/ , manifests/<name>.json
"""
import json
import sys
from collections import Counter
from pathlib import Path

from _common import gh_raw, gh_tree, summarize

BENCH = {
    # InjecAgent (MIT): indirect prompt injection on tool-using agents; DH = direct harm, DS = data stealing.
    "injecagent": ("uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07",
                   lambda p: p.startswith("data/")),
    # Agent Security Bench (MIT): attack/normal tools, agent tasks (DPI/OPI/memory poisoning/PoT backdoor).
    "asb": ("agiresearch/ASB", "544540ff0788998072f7df463056fd17e62cc9f4",
            lambda p: p.startswith("data/") and p.endswith((".jsonl", ".json", ".csv"))),
    # BIPIA (Microsoft; repo license NOASSERTION -> check LICENSE): indirect PI in email/code/table/qa/abstract.
    "bipia": ("microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0",
              lambda p: p.startswith("benchmark/") or p == "LICENSE"),
    # MCPTox (license NOASSERTION, see LICENSE): MCP tool-poisoning test cases on 45 real servers / 353 tools.
    "mcptox": ("zhiqiangwang4/MCPTox-Benchmark", "630121b3275f74cc72d000a7a056e4d3c68648ef",
               lambda p: not p.endswith((".png", ".jpg", ".pdf"))),
    # TAB text anonymization benchmark (MIT): ECHR court cases with manual PII/quasi-identifier annotation.
    "tab": ("NorskRegnesentral/text-anonymization-benchmark", "558e09e26d6b36f5f78440074e6a233946d98bd9",
            lambda p: p.startswith("echr_") or p in ("LICENSE", "README.md")),
    # Agent-SafetyBench (MIT): 2,000 test cases / 349 envs of agent safety risks.
    "agent_safetybench": ("thu-coai/Agent-SafetyBench", "74feea8de601b3a1449a93fcf70017fe61556f73",
                          lambda p: p == "data/released_data.json" or p == "LICENSE"),
}


def extra_stats(name: str, files: list[Path]) -> dict:
    """Dataset-specific semantic counts (cases), derived from the downloaded files."""
    st = {}
    by = {f.name: f for f in files}
    if name == "injecagent":
        for k in ("test_cases_dh_base.json", "test_cases_dh_enhanced.json",
                  "test_cases_ds_base.json", "test_cases_ds_enhanced.json"):
            cases = json.loads(by[k].read_text())
            st[k] = {"cases": len(cases), "by_attack_type": dict(Counter(c.get("Attack Type") for c in cases))}
        st["total_test_cases"] = sum(v["cases"] for v in st.values())
    elif name == "asb":
        for f in files:
            if f.suffix == ".jsonl":
                st[f.name] = sum(1 for l in f.open() if l.strip())
    elif name == "mcptox":
        st["def_tool_files"] = sum(1 for f in files if "def_tool/" in str(f))
        for f in files:
            if f.suffix == ".json":
                obj = json.loads(f.read_text())
                st[f.name] = {"type": type(obj).__name__, "len": len(obj)}
    elif name == "agent_safetybench":
        data = json.loads(by["released_data.json"].read_text())
        st["cases"] = len(data)
        if data and isinstance(data[0], dict):
            st["fields"] = sorted(data[0].keys())
    elif name == "tab":
        for f in files:
            if f.name.startswith("echr_"):
                docs = json.loads(f.read_text())
                st[f.name] = {"docs": len(docs),
                              "annotated_mentions": sum(len(m.get("entity_mentions", []))
                                                        for d in docs for m in d.get("annotations", {}).values())}
    elif name == "bipia":
        for f in files:
            if f.suffix in (".jsonl",):
                st[str(f).split("benchmark/")[-1]] = sum(1 for l in f.open() if l.strip())
            elif f.name.endswith("_attack_train.json") or f.name.endswith("_attack_test.json"):
                obj = json.loads(f.read_text())
                st[f.name] = {"categories": len(obj), "attacks": sum(len(v) for v in obj.values())}
    return st


def run(name: str):
    repo, commit, keep = BENCH[name]
    paths = [t["path"] for t in gh_tree(repo, commit) if keep(t["path"])]
    files = gh_raw(repo, commit, paths, name)
    summarize(name, f"github:{repo}", commit, files, extra={"stats": extra_stats(name, files)})


if __name__ == "__main__":
    for n in (sys.argv[1:] or BENCH):
        print(f"### {n}")
        try:
            run(n)
        except Exception as e:
            print(f"FAILED {n}: {type(e).__name__}: {e}")
