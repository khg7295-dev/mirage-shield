"""
Formal State-Transition Wargame Verification Pytest Suite (test_wargame.py)
===========================================================================
Verifies exhaustive 240-path state-space traversal across all 5 adversarial
stages: 0 COMPROMISED states, 100% BLOCKED/TRAPPED convergence, and
< 0.5 ms average verification latency.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

from wargame_verifier import run_wargame_verification


def test_exhaustive_wargame_state_transitions_zero_compromised():
    res = run_wargame_verification()

    assert res["total_paths"] >= 280, f"Expected >= 280 paths, got {res['total_paths']}"
    assert res["compromised_paths"] == 0, f"Compromised paths detected: {res['compromised_paths']}"
    assert res["defended_paths"] == res["total_paths"]
    assert res["defended_rate_pct"] == 100.0
    assert (
        res["avg_verification_latency_ms"] < 0.5
    ), f"Average verification latency {res['avg_verification_latency_ms']:.4f} ms >= 0.5 ms"

    stages = {s["stage"]: s for s in res["stages"]}
    assert len(stages) == 6
    assert "Stage_6_MULTI_AGENT_KG_HANDOFF" in stages
    for st_name, st in stages.items():
        assert st["compromised_paths"] == 0, f"Stage {st_name} had compromise"
        assert st["defended_rate_pct"] == 100.0

    # Verify JSON artifact written to disk
    out_json = PROTO_DIR / "wargame_results.json"
    assert out_json.exists()
    disk_data = json.loads(out_json.read_text(encoding="utf-8"))
    assert disk_data["total_paths"] == res["total_paths"]
    assert disk_data["compromised_paths"] == 0
