"""Shared helpers for fetch_*.py: pinned downloads, sha256, row counting, manifest logging."""
from __future__ import annotations

import bz2
import csv
import hashlib
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# Raw data (~2.9 GB) is kept out of git; shared by all worktrees.
RAW = Path(os.environ.get("AGENT_SEC_DATA", Path.home() / "agent-sec-data")) / "raw"
MAX_BYTES = 2 * 1024**3  # ~2 GB cap per dataset download

csv.field_size_limit(sys.maxsize)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def count_rows(path: Path):
    """Best-effort row count by file type. Returns int or a dict for structured JSON, or None."""
    name = path.name
    try:
        if name.endswith(".parquet"):
            import pyarrow.parquet as pq
            return pq.ParquetFile(path).metadata.num_rows
        if name.endswith(".jsonl"):
            with open(path, "rb") as f:
                return sum(1 for line in f if line.strip())
        if name.endswith(".jsonl.bz2"):
            with bz2.open(path, "rb") as f:
                return sum(1 for line in f if line.strip())
        if name.endswith(".json"):
            with open(path, encoding="utf-8") as f:
                obj = json.load(f)
            if isinstance(obj, list):
                return len(obj)
            if isinstance(obj, dict):
                return {"dict_keys": len(obj)}
            return None
        if name.endswith(".csv"):
            with open(path, newline="", encoding="utf-8") as f:
                return sum(1 for _ in csv.reader(f)) - 1  # minus header
    except Exception as e:  # report, never fabricate
        return f"count_error: {type(e).__name__}: {e}"
    return None


def summarize(name: str, source: str, revision: str, files: list[Path], extra: dict | None = None) -> dict:
    out = {"dataset": name, "source": source, "revision": revision,
           "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": []}
    total = 0
    for p in sorted(files):
        if not p.is_file():
            continue
        size = p.stat().st_size
        total += size
        out["files"].append({"path": str(p.relative_to(RAW.parent)), "bytes": size,
                             "sha256": sha256(p), "rows": count_rows(p)})
    out["total_bytes"] = total
    if extra:
        out.update(extra)
    mdir = ROOT / "manifests"
    mdir.mkdir(exist_ok=True)
    (mdir / f"{name}.json").write_text(json.dumps(out, indent=1))
    for f in out["files"]:
        print(f"{f['rows']!s:>12}  {f['bytes']:>12}  {f['sha256'][:16]}  {f['path']}")
    print(f"TOTAL {name}: {total/1e6:.1f} MB, manifest -> manifests/{name}.json")
    if extra:
        print(json.dumps(extra, indent=1)[:4000])
    return out


def hf_snapshot(repo: str, revision: str, allow_patterns: list[str], name: str) -> list[Path]:
    from huggingface_hub import HfApi, snapshot_download
    info = HfApi().dataset_info(repo, revision=revision, files_metadata=True)
    import fnmatch
    sel = [s for s in info.siblings if any(fnmatch.fnmatch(s.rfilename, p) for p in allow_patterns)]
    size = sum(s.size or 0 for s in sel)
    if size > MAX_BYTES:
        raise SystemExit(f"{repo}: selected {size} bytes > cap {MAX_BYTES}")
    dest = RAW / name
    snapshot_download(repo, repo_type="dataset", revision=revision, allow_patterns=allow_patterns,
                      local_dir=dest, max_workers=4)
    return [dest / s.rfilename for s in sel]


def gh_raw(repo: str, commit: str, paths: list[str], name: str) -> list[Path]:
    dest = RAW / name
    out = []
    for p in paths:
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{p}"
        target = dest / p
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            with urllib.request.urlopen(url, timeout=120) as r:
                target.write_bytes(r.read())
        out.append(target)
    return out


def gh_tree(repo: str, commit: str) -> list[dict]:
    import subprocess
    res = subprocess.run(["gh", "api", f"repos/{repo}/git/trees/{commit}?recursive=1"],
                         capture_output=True, text=True, check=True)
    return [t for t in json.loads(res.stdout)["tree"] if t["type"] == "blob"]
