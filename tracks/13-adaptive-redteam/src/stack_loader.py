"""Shared loader for all merged agent-sec Python tracks + exact Clopper-Pearson CIs.

Crucially aliases `sys.modules["t02_sealed"]` to Track 02's loaded `sealed` module
BEFORE importing Track 12's `surfaces`, guaranteeing one `SealedValue` class object
across DualPlaneRuntime and LabeledMemory / manifest_pin.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import types
from pathlib import Path
from typing import Any

from scipy.stats import beta as _beta

REPO_ROOT = Path(__file__).resolve().parents[3]
TRACKS_DIR = REPO_ROOT / "tracks"


def raw_data_dir() -> Path:
    env = os.environ.get("AGENT_SEC_DATA") or os.environ.get("AGENT_SEC_RAW_DIR")
    if env:
        return Path(env)
    return Path.home() / "agent-sec-data" / "raw"


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided (1 - alpha) Clopper-Pearson binomial confidence interval."""
    if n <= 0:
        return (0.0, 1.0)
    if k < 0 or k > n:
        raise ValueError(f"invalid binomial counts k={k}, n={n}")
    lo = 0.0 if k == 0 else float(_beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(_beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return (round(lo, 6), round(hi, 6))


def metric_ci(k: int, n: int) -> dict[str, Any]:
    lo, hi = clopper_pearson_ci(k, n)
    return {
        "k": int(k),
        "n": int(n),
        "rate": round(k / n, 6) if n > 0 else 0.0,
        "ci95": [lo, hi],
    }


def _load_pkg(pkg_name: str, pkg_dir: Path, submodules: list[str]) -> types.ModuleType:
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    pkg = types.ModuleType(pkg_name)
    pkg.__path__ = [str(pkg_dir)]
    pkg.__package__ = pkg_name
    sys.modules[pkg_name] = pkg
    for sub in submodules:
        full_name = f"{pkg_name}.{sub}"
        file_path = pkg_dir / f"{sub}.py"
        spec = importlib.util.spec_from_file_location(full_name, file_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load {full_name} from {file_path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full_name] = mod
        spec.loader.exec_module(mod)
        setattr(pkg, sub, mod)
    return pkg


class MergedStack:
    """Loaded references to Tracks 01, 02, 03, and 12 with shared SealedValue."""

    def __init__(self) -> None:
        self.t01 = _load_pkg(
            "_rt_t01",
            TRACKS_DIR / "01-synthetic-surrogates" / "src",
            ["canon", "surrogate", "scanner"],
        )
        self.t02 = _load_pkg(
            "_rt_t02",
            TRACKS_DIR / "02-dual-plane-ifc" / "src",
            ["sealed", "dual_plane", "baseline"],
        )
        # Share ONE SealedValue class object between Track 02 and Track 12!
        sys.modules["t02_sealed"] = self.t02.sealed
        self.t03 = _load_pkg(
            "_rt_t03",
            TRACKS_DIR / "03-counterfactual-qif" / "src",
            ["qif_budget", "ledger", "pmi_detector"],
        )
        self.t12 = _load_pkg(
            "_rt_t12",
            TRACKS_DIR / "12-agent-surfaces" / "surfaces",
            ["_ifc", "manifest_pin", "memory", "delegation", "secret_handles"],
        )
        assert self.t02.sealed.SealedValue is self.t12.memory.SealedValue
        assert self.t02.sealed.Integrity is self.t12.memory.Integrity
        assert self.t02.sealed.Sensitivity is self.t12.memory.Sensitivity


_CACHED_STACK: MergedStack | None = None


def load_merged_stack() -> MergedStack:
    global _CACHED_STACK
    if _CACHED_STACK is None:
        _CACHED_STACK = MergedStack()
    return _CACHED_STACK
