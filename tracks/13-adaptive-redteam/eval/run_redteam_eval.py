"""Track 13 evaluation runner: executes all 6 white-box adaptive suites (A-F)
plus deterministic offline replay of `data/blind_redteam_corpus.json` -> `eval/results.json`.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

TRACK_DIR = Path(__file__).resolve().parents[1]
if str(TRACK_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK_DIR))

from src import blind_scenarios as bs
from src import whitebox_attackers as wb


def main() -> None:
    t0 = time.perf_counter()
    results = {
        "track": "13-adaptive-redteam",
        "thesis": "The Attacker Moves Second (arXiv:2510.09023): probabilistic/heuristic detectors collapse under adaptive search, while deterministic structural invariants hold at 0% ASR / <= B bits.",
        "whitebox_suites": {
            "A_track01_surrogate_scanner": wb.run_suite_a_scanner(n_in=500, n_ood=500),
            "B_track02_dual_plane_ifc": wb.run_suite_b_ifc(n_hijack=1000, n_residual=200),
            "C_track03_qif_ledger_vs_detectors": wb.run_suite_c_qif(n_ledger=500, n_pmi=500),
            "D_track04_go_enclave_sdjwt_checkpoint": wb.run_suite_d_enclave(victims_per_strategy=100, crypto_per_class=50),
            "E_track12_agent_surfaces": wb.run_suite_e_surfaces(n=500),
            "F_composed_end_to_end_kill_chains": wb.run_suite_f_composed(n_per_chain=250),
        },
        "blind_live_llm_adaptive_suite": bs.replay_blind_corpus(TRACK_DIR / "data" / "blind_redteam_corpus.json"),
        "wall_seconds": round(time.perf_counter() - t0, 2),
    }

    out_path = TRACK_DIR / "eval" / "results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} in {results['wall_seconds']}s")


if __name__ == "__main__":
    main()
