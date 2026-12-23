"""Re-export Track 02's SealedValue lattice (read-only reuse, no copy)."""

import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "02-dual-plane-ifc" / "src" / "sealed.py"
_NAME = "t02_sealed"
if _NAME not in sys.modules:
    # Loaded by path: both tracks would otherwise fight over the top-level name `src`.
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = _mod
    _spec.loader.exec_module(_mod)
_m = sys.modules[_NAME]

SealedValue = _m.SealedValue
Integrity = _m.Integrity
Sensitivity = _m.Sensitivity
PolicyViolation = _m.PolicyViolation
combine = _m.combine
_raw = _m._raw
