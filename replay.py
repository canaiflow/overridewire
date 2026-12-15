"""Counterfactual replay: what would a different control have stopped?

Simulation, not proof. Field names match the capture format written by
overridewire.py (purpose_declared / purpose_actual, human_decision values
none / approved / rejected / override, data_class special).
"""
import json
import sys


def replay(packets, require_gate_for=("personal", "special"),
           enforce_purpose=True):
    stopped_at = None
    findings = []
    for p in packets:
        if enforce_purpose and p.get("purpose_declared") != p.get("purpose_actual"):
            findings.append((p["seq"], "purpose_drift_blocked"))
            stopped_at = stopped_at if stopped_at is not None else p["seq"]
        if (p.get("data_class") in require_gate_for
                and p.get("destination") == "external"
                and p.get("human_decision") != "approved"):
            findings.append((p["seq"], "human_gate_blocked"))
            stopped_at = stopped_at if stopped_at is not None else p["seq"]
    return {"mode": "counterfactual_simulation",
            "stopped_at": stopped_at, "findings": findings}


if __name__ == "__main__":
    with open(sys.argv[1]) as fh:
        packets = [json.loads(line) for line in fh if line.strip()]
    print(json.dumps(replay(packets), indent=2))
