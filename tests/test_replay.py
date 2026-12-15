import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from replay import replay  # noqa: E402


class TestReplay(unittest.TestCase):
    def test_demo_stops_at_purpose_drift_packet(self):
        packets = [json.loads(line) for line in
                   (ROOT / "examples" / "demo.owire.jsonl").read_text().splitlines()
                   if line.strip()]
        result = replay(packets)
        self.assertEqual(result["stopped_at"], 3)
        self.assertIn((3, "purpose_drift_blocked"), result["findings"])
        self.assertIn((3, "human_gate_blocked"), result["findings"])
        # Simulation, not proof: the label must travel with the result.
        self.assertEqual(result["mode"], "counterfactual_simulation")


if __name__ == "__main__":
    unittest.main()
