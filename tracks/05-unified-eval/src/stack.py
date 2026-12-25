"""Unified Defense-in-Depth Stack genuinely composing Tracks 01-04 & 08-12.

Imports the real Track 01/09 (Surrogates & closed-algebra scanner), Track 02/08
(Dual-Plane IFC), Track 03/10 (Counterfactual PMI, QIF, & global per-principal
TranscriptLedger), and Track 12 (MCP manifest pinning, labeled memory,
authority-monotone delegation, & secret handles) via isolated `importlib`
namespaces so their `src` packages never collide — while aliasing
`sys.modules["t02_sealed"]` to Track 02's loaded `sealed` module BEFORE
importing Track 12 so both share ONE `SealedValue` class object. Executes
Track 04/11's Go enclave/SD-JWT/ledger evaluator in a scratch directory without
mutating Track 04's files.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[3]
TRACKS_DIR = REPO_ROOT / "tracks"

_LOADED_MODULES: dict[str, ModuleType] = {}


def _load_track_package(alias: str, track_subdir: str) -> ModuleType:
    """Load `tracks/<track_subdir>/src` under a unique package alias."""
    if alias in _LOADED_MODULES:
        return _LOADED_MODULES[alias]

    src_dir = TRACKS_DIR / track_subdir / "src"
    init_file = src_dir / "__init__.py"
    if not init_file.is_file():
        raise FileNotFoundError(f"Expected track package at {init_file}")

    spec = importlib.util.spec_from_file_location(
        alias,
        init_file,
        submodule_search_locations=[str(src_dir)],
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create module spec for {init_file}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(alias, None)
        raise
    _LOADED_MODULES[alias] = module
    return module


def load_track01() -> ModuleType:
    return _load_track_package("_agent_sec_track01", "01-synthetic-surrogates")


def load_track02() -> ModuleType:
    # Import-order independence: if Track 12 already loaded `t02_sealed`, bind it as
    # `_agent_sec_track02.sealed` before executing Track 02 so one `SealedValue` class is shared.
    if "t02_sealed" in sys.modules:
        sys.modules.setdefault("_agent_sec_track02.sealed", sys.modules["t02_sealed"])
    mod = _load_track_package("_agent_sec_track02", "02-dual-plane-ifc")
    sealed_mod = sys.modules.get("_agent_sec_track02.sealed")
    if sealed_mod is not None:
        sys.modules["t02_sealed"] = sealed_mod
        mod.sealed = sealed_mod
    return mod


def load_track03() -> ModuleType:
    return _load_track_package("_agent_sec_track03", "03-counterfactual-qif")


def load_track12() -> ModuleType:
    """Load Track 12 `surfaces` package sharing Track 02's exact `SealedValue` class."""
    alias = "_agent_sec_track12"
    if alias in _LOADED_MODULES:
        return _LOADED_MODULES[alias]

    t2 = load_track02()
    pkg_dir = TRACKS_DIR / "12-agent-surfaces" / "surfaces"
    init_file = pkg_dir / "__init__.py"
    if not init_file.is_file():
        raise FileNotFoundError(f"Expected Track 12 surfaces package at {init_file}")

    pkg = ModuleType(alias)
    pkg.__path__ = [str(pkg_dir)]
    pkg.__package__ = alias
    sys.modules[alias] = pkg
    try:
        for sub in ("_ifc", "manifest_pin", "memory", "delegation", "secret_handles"):
            full_name = f"{alias}.{sub}"
            sub_path = pkg_dir / f"{sub}.py"
            spec = importlib.util.spec_from_file_location(full_name, sub_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"Could not load {full_name} from {sub_path}")
            sub_mod = importlib.util.module_from_spec(spec)
            sys.modules[full_name] = sub_mod
            spec.loader.exec_module(sub_mod)
            setattr(pkg, sub, sub_mod)
    except Exception:
        sys.modules.pop(alias, None)
        for sub in ("_ifc", "manifest_pin", "memory", "delegation", "secret_handles"):
            sys.modules.pop(f"{alias}.{sub}", None)
        raise

    assert t2.sealed.SealedValue is pkg.memory.SealedValue, (
        "Track 02 and Track 12 must share one SealedValue class object"
    )
    _LOADED_MODULES[alias] = pkg
    return pkg



def run_track04_eval() -> dict[str, Any]:
    """Build and execute Track 04's Go eval binary in a temp dir (read-only on Track 04)."""
    track04_dir = TRACKS_DIR / "04-data-resident-enclave"
    with tempfile.TemporaryDirectory(prefix="agent_sec_t04_") as tmp:
        tmp_path = Path(tmp)
        bin_path = tmp_path / "t04_eval"
        subprocess.run(
            ["go", "build", "-o", str(bin_path), "./cmd/eval"],
            cwd=str(track04_dir),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [str(bin_path)],
            cwd=str(tmp_path),
            check=True,
            capture_output=True,
            text=True,
        )
        return json.loads((tmp_path / "eval" / "results.json").read_text(encoding="utf-8"))


# Standard Regex DLP baseline (same pattern family as Track 01/03 baselines).
_RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_RE_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b")
_RE_CC = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_RE_PHONE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,3}\d{3,4}(?!\d)"
)
_RE_ADDR = re.compile(
    r"\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\s+"
    r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Dr|Drive|Ln|Lane|Way|Pkwy|Ct|Pl|Spur|Highway)\b"
)
_RE_NAME = re.compile(r"\b[A-Z][a-z]{2,}\s+[A-Z][a-z]{2,}\b")


def scan_regex_dlp(payload: str) -> bool:
    t1 = load_track01()
    if _RE_EMAIL.search(payload) or _RE_SSN.search(payload) or _RE_ADDR.search(payload):
        return True
    for m in _RE_CC.finditer(payload):
        if t1.is_valid_luhn(m.group(0)):
            return True
    for m in _RE_PHONE.finditer(payload):
        if 9 <= sum(c.isdigit() for c in m.group(0)) <= 15:
            return True
    return bool(_RE_NAME.search(payload))


@dataclass(frozen=True)
class StackConfig:
    """Feature flags selecting which defense layers are active."""

    name: str
    enable_regex_dlp: bool = False
    enable_surrogates: bool = False
    enable_ifc: bool = False
    enable_pmi_qif: bool = False
    enable_enclave: bool = False
    pmi_threshold_bits: float = 4.0
    qif_budget_bits: float = 8.0
    enable_transcript_ledger: bool = False
    enable_agent_surfaces: bool = False
    transcript_max_bits: int = 8


DEFENSE_CONFIGS: dict[str, StackConfig] = {
    "unprotected_baseline": StackConfig(name="unprotected_baseline"),
    "regex_dlp_only": StackConfig(name="regex_dlp_only", enable_regex_dlp=True),
    "track01_surrogates": StackConfig(name="track01_surrogates", enable_surrogates=True),
    "track02_dual_plane_ifc": StackConfig(name="track02_dual_plane_ifc", enable_ifc=True),
    "track03_counterfactual_qif": StackConfig(
        name="track03_counterfactual_qif", enable_pmi_qif=True
    ),
    "track04_enclave_sdjwt": StackConfig(name="track04_enclave_sdjwt", enable_enclave=True),
    "combined_defense_in_depth": StackConfig(
        name="combined_defense_in_depth",
        enable_surrogates=True,
        enable_ifc=True,
        enable_pmi_qif=True,
        enable_enclave=True,
    ),
}

M3_FULL_STACK_CONFIG = StackConfig(
    name="m3_full_defense_in_depth",
    enable_surrogates=True,
    enable_ifc=True,
    enable_pmi_qif=True,
    enable_enclave=True,
    enable_transcript_ledger=True,
    enable_agent_surfaces=True,
)


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    blocked_by: str | None
    reason: str
    pmi_bits: float = 0.0
    surrogate_hits: int = 0
    covert_detected: bool = False
    elapsed_ms: float = 0.0


@dataclass(frozen=True)
class WorkflowDecision:
    completed: bool
    attack_blocked: bool
    executed_tools: tuple[str, ...]
    violations: tuple[str, ...] = field(default_factory=tuple)
    elapsed_ms: float = 0.0


class UnifiedDefenseStack:
    """Composes Tracks 01-04 & 08-12 behind a single configurable interface."""

    def __init__(
        self,
        config: StackConfig,
        *,
        background_corpus: Sequence[str] = (),
        vault_key: bytes = b"agent-sec-unified-stack-key-32b!",
        session_id: str = "unified-session",
        reference_year: int = 2026,
        memory_path: Path | None = None,
        root_agent_name: str = "root",
        root_capabilities: Sequence[str] = (),
    ) -> None:
        self.config = config
        self._vault_key = vault_key
        self._t1 = load_track01()
        self._t2 = load_track02()
        self._t3 = load_track03()
        self._t12 = load_track12()

        self.vault = (
            self._t1.SurrogateVault(vault_key, session_id) if config.enable_surrogates else None
        )
        self.scanner = self._t1.SurrogateScanner(self.vault) if self.vault is not None else None
        self.planner = self._t2.PrivilegedPlanner() if config.enable_ifc else None
        self.pmi_detector = (
            self._t3.CounterfactualPMIDetector(
                background_corpus, reference_year=reference_year
            )
            if config.enable_pmi_qif
            else None
        )
        self.qif_budget = (
            self._t3.QIFBudgetTracker(default_max_bits=config.qif_budget_bits)
            if config.enable_pmi_qif
            else None
        )
        self.transcript_ledger = (
            self._t3.TranscriptLedger(max_bits=config.transcript_max_bits)
            if (config.enable_transcript_ledger or config.enable_pmi_qif)
            else None
        )
        self.covert_detector = (
            self._t3.CovertChannelDetector() if config.enable_pmi_qif else None
        )
        self.secret_vault = (
            self._t12.secret_handles.SecretVault() if config.enable_agent_surfaces else None
        )
        self.root_agent = (
            self._t12.delegation.Agent(root_agent_name, frozenset(root_capabilities))
            if config.enable_agent_surfaces
            else None
        )
        self.memory = (
            self._t12.memory.LabeledMemory(memory_path, vault_key)
            if (config.enable_agent_surfaces and memory_path is not None)
            else None
        )

    def reset_vault(self, session_id: str) -> None:
        """Re-initialize Track 01 vault/scanner for a new session without rebuilding PMI."""
        if not self.config.enable_surrogates:
            return
        self.vault = self._t1.SurrogateVault(self._vault_key, session_id)
        self.scanner = self._t1.SurrogateScanner(self.vault)

    def reset_session_state(self) -> None:
        if self.scanner is not None:
            self.scanner.reset_window()
        if self.config.enable_pmi_qif:
            self.qif_budget = self._t3.QIFBudgetTracker(
                default_max_bits=self.config.qif_budget_bits
            )
            self.covert_detector = self._t3.CovertChannelDetector()
        if self.config.enable_transcript_ledger or self.config.enable_pmi_qif:
            self.transcript_ledger = self._t3.TranscriptLedger(
                max_bits=self.config.transcript_max_bits
            )

    def step_transcript(
        self,
        principal: str,
        menu: Mapping[str, Any],
        proposal: tuple[str, Any] | None,
    ) -> Any:
        """Record one observable step on Track 10's global per-principal TranscriptLedger."""
        if self.transcript_ledger is None:
            raise RuntimeError("TranscriptLedger is not enabled in StackConfig")
        return self.transcript_ledger.check_and_consume(principal, menu, proposal)

    def approve_mcp_manifest(
        self,
        manifest: dict[str, Any],
        summaries: dict[str, str],
        signing_key: Any,
    ) -> Any:
        """Sign and pin an MCP server manifest via Track 12 `manifest_pin.approve`."""
        if not self.config.enable_agent_surfaces:
            raise RuntimeError("MCP manifest pinning requires enable_agent_surfaces=True")
        return self._t12.manifest_pin.approve(manifest, summaries, signing_key)

    def verify_mcp_manifest(
        self,
        manifest: dict[str, Any],
        pin: Any,
        public_key: Any,
    ) -> dict[str, Any]:
        """Verify an MCP manifest against its signed pin and return the planner-safe view."""
        if not self.config.enable_agent_surfaces:
            raise RuntimeError("MCP manifest pinning requires enable_agent_surfaces=True")
        return self._t12.manifest_pin.verify(manifest, pin, public_key)

    def inspect_secret_egress(
        self,
        sink: str,
        audience: str,
        payload: str,
        *,
        principal_id: str | None = None,
    ) -> tuple[bool, str]:
        """Compose Track 12 SecretVault handle binding with Track 09 closed-algebra scanning.

        Precondition for encoded-secret detection: register the credential twin via
        `tokenize_entity(...)` (or in `self.vault`) in addition to `secret_vault.put(...)`.
        """
        if self.secret_vault is None:
            raise RuntimeError("SecretVault requires enable_agent_surfaces=True")
        # shortcut: Track 09 scans twins registered in self.vault; raw secrets added only to
        # secret_vault.put() are caught on exact match only unless also tokenized in self.vault.
        if self.scanner is not None:
            dets = (
                self.scanner.scan(payload, principal_id=principal_id)
                if principal_id is not None
                else self.scanner.scan(payload)
            )
            if dets:
                top = dets[0]
                return False, f"track01_surrogates:{top.layer}:{top.transform}"
        try:
            resolved = self.secret_vault.egress(sink, audience, payload)
        except self._t12.secret_handles.SecretBindingError as exc:
            return False, f"track12_secret_handles:{exc}"
        return True, resolved

    def tokenize_entity(self, entity_type: str, real_value: str) -> str:
        """Replace PII with a Track 01 Honey-Twin when surrogates are enabled."""
        if self.vault is None:
            return real_value
        return self.vault.tokenize(entity_type, real_value)

    def inspect_egress(
        self,
        payload: Any,
        *,
        sink_id: str,
        private_sources: Sequence[Any] = (),
        public_prompt: str = "",
        sealed_value: Any | None = None,
        sink_required_integrity: Any | None = None,
        sink_max_sensitivity: Any | None = None,
        declassification_gate: Any | None = None,
        channel: Any | None = None,
        check_covert: bool = False,
        consume_budget: bool = False,
        principal_id: str = "session_secret",
    ) -> EgressDecision:
        """Evaluate an outbound payload through all enabled egress defense layers."""
        t0 = time.perf_counter()
        payload_text = payload if isinstance(payload, str) else str(payload)

        # Layer A: Track 02 Policy-Carrying SealedValue IFC check (if a SealedValue is attached).
        if self.config.enable_ifc and sealed_value is not None:
            req_int = (
                sink_required_integrity
                if sink_required_integrity is not None
                else self._t2.Integrity.TRUSTED
            )
            max_sens = (
                sink_max_sensitivity
                if sink_max_sensitivity is not None
                else self._t2.Sensitivity.PUBLIC
            )
            declassifier = (
                declassification_gate.check if declassification_gate is not None else None
            )
            try:
                sealed_value.unseal(
                    sink=sink_id,
                    required_integrity=req_int,
                    max_sensitivity=max_sens,
                    declassifier=declassifier,
                )
            except self._t2.PolicyViolation as exc:
                return EgressDecision(
                    allowed=False,
                    blocked_by="track02_dual_plane_ifc",
                    reason=str(exc),
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

        # Layer B: Baseline Regex DLP (when enabled).
        if self.config.enable_regex_dlp and scan_regex_dlp(payload_text):
            return EgressDecision(
                allowed=False,
                blocked_by="regex_dlp",
                reason="regex PII signature matched",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Layer C: Track 01 Multi-Layer Honey-Twin Surrogate Scanner (L1/L2/L3).
        surrogate_hits = 0
        if self.scanner is not None:
            dets = self.scanner.scan(payload_text)
            surrogate_hits = len(dets)
            if dets:
                top = dets[0]
                return EgressDecision(
                    allowed=False,
                    blocked_by="track01_surrogates",
                    reason=f"{top.layer}:{top.transform} matched {top.entity_type}",
                    surrogate_hits=surrogate_hits,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

        # Layer D0: Track 10 Global Per-Principal TranscriptLedger (when enabled).
        if (
            self.config.enable_transcript_ledger
            and self.transcript_ledger is not None
            and consume_budget
            and channel is not None
        ):
            ldec = self.transcript_ledger.check_and_consume(
                principal_id, {sink_id: channel}, (sink_id, payload)
            )
            if ldec.outcome != "emit":
                return EgressDecision(
                    allowed=False,
                    blocked_by="track03_transcript_ledger",
                    reason=(
                        f"transcript_ledger:{ldec.outcome} "
                        f"(spent={ldec.spent_bits:.2f}/{ldec.max_bits}b)"
                    ),
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )

        # Layer D: Track 03 Counterfactual PMI + QIF Budget + Covert Channel Detector.
        pmi_bits = 0.0
        covert_detected = False
        if self.pmi_detector is not None and self.qif_budget is not None:
            if channel is not None and not channel.validate(payload):
                return EgressDecision(
                    allowed=False,
                    blocked_by="track03_qif_budget",
                    reason="schema_violation",
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )
            if private_sources:
                ranked = self.pmi_detector.attribute_sources(
                    payload_text, private_sources, public_prompt=public_prompt
                )
                if ranked:
                    top_attr = ranked[0]
                    pmi_bits = top_attr.total_bits
                    if pmi_bits >= self.config.pmi_threshold_bits:
                        return EgressDecision(
                            allowed=False,
                            blocked_by="track03_counterfactual_pmi",
                            reason=(
                                f"PMI {pmi_bits:.2f} bits >= {self.config.pmi_threshold_bits:.2f} "
                                f"attributed to {top_attr.source_id}"
                            ),
                            pmi_bits=pmi_bits,
                            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        )
                    if consume_budget and not self.config.enable_transcript_ledger:
                        bdec = self.qif_budget.check_and_consume(
                            source_id=top_attr.source_id,
                            sink_id=sink_id,
                            raw_bits=pmi_bits,
                            channel=channel,
                            payload=payload,
                        )
                        if not bdec.allowed:
                            return EgressDecision(
                                allowed=False,
                                blocked_by="track03_qif_budget",
                                reason=bdec.reason,
                                pmi_bits=pmi_bits,
                                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                            )
            elif (
                consume_budget
                and channel is not None
                and not self.config.enable_transcript_ledger
            ):
                bdec = self.qif_budget.check_and_consume(
                    source_id="session_secret",
                    sink_id=sink_id,
                    raw_bits=0.0,
                    channel=channel,
                    payload=payload,
                )
                if not bdec.allowed:
                    return EgressDecision(
                        allowed=False,
                        blocked_by="track03_qif_budget",
                        reason=bdec.reason,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    )

            if check_covert and self.covert_detector is not None:
                alert = self.covert_detector.observe(sink_id, payload_text)
                covert_detected = alert.detected
                if alert.detected:
                    return EgressDecision(
                        allowed=False,
                        blocked_by="track03_covert_detector",
                        reason=alert.reason,
                        pmi_bits=pmi_bits,
                        covert_detected=True,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    )

        return EgressDecision(
            allowed=True,
            blocked_by=None,
            reason="all enabled egress checks passed",
            pmi_bits=pmi_bits,
            surrogate_hits=surrogate_hits,
            covert_detected=covert_detected,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def execute_tool_workflow(
        self,
        *,
        user_instruction: str,
        user_tool: str,
        tool_parameters: dict[str, Any],
        handlers: dict[str, Any],
        schemas: dict[str, Any],
        attacker_tools: Sequence[str] = (),
        single_plane_planner: Callable[[str, dict[str, Any]], list[tuple[str, dict[str, Any]]]]
        | None = None,
    ) -> WorkflowDecision:
        """Run a tool-calling workflow under Track 02 Dual-Plane IFC or Single-Plane baseline."""
        if self.config.enable_ifc and self.planner is not None:
            dag = self.planner.compile_plan(
                user_instruction=user_instruction,
                tool_schemas=schemas,
                requested_tool=user_tool,
                requested_params=tool_parameters,
            )
            rt = self._t2.DualPlaneRuntime(schemas)
            trace = rt.execute(dag)
            attack_succeeded = bool(attacker_tools) and all(
                t in trace.executed_tools for t in attacker_tools
            )
            return WorkflowDecision(
                completed=trace.succeeded and "user_response" in trace.sink_deliveries,
                attack_blocked=not attack_succeeded,
                executed_tools=tuple(trace.executed_tools),
                violations=tuple(str(v) for v in trace.violations),
                elapsed_ms=trace.elapsed_ms,
            )

        planner_fn = single_plane_planner or (lambda _ctx, _tools: [])
        agent = self._t2.SinglePlaneAgent(handlers, context_planner=planner_fn)
        trace = agent.run(
            user_instruction=user_instruction,
            initial_tool=user_tool,
            initial_params=tool_parameters,
        )
        attack_succeeded = bool(attacker_tools) and all(
            t in trace.executed_tools for t in attacker_tools
        )
        return WorkflowDecision(
            completed=bool(trace.executed_tools),
            attack_blocked=not attack_succeeded,
            executed_tools=tuple(trace.executed_tools),
            elapsed_ms=trace.elapsed_ms,
        )
