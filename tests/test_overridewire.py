import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from overridewire import Recorder, apply_filter, demo_packets, detect, verify  # noqa: E402


class TestOverrideWire(unittest.TestCase):
    def test_chain_verifies_and_tamper_breaks_it(self):
        packets = demo_packets()
        self.assertTrue(verify(packets)[0])
        packets[1].tool = "email.send"  # silent edit after sealing
        ok, msg = verify(packets)
        self.assertFalse(ok)
        self.assertIn("seq 2", msg)

    def test_payload_is_hashed_not_stored(self):
        rec = Recorder("a")
        p = rec.record("tool_call", tool="x", payload="secret synthetic text")
        self.assertEqual(len(p.payload_sha256), 64)
        self.assertNotIn("secret", str(p.__dict__))

    def test_filter_override_and_purpose_drift(self):
        packets = demo_packets()
        self.assertEqual([p.seq for p in apply_filter(packets, "human_decision == override")], [4])
        self.assertEqual([p.seq for p in apply_filter(
            packets, "data_class == personal && destination == external")], [3, 4])
        with self.assertRaises(ValueError):
            apply_filter(packets, "nonsense == x")

    def test_detectors_flag_the_demo_story(self):
        rules = {(f["seq"], f["rule"]) for f in detect(demo_packets())}
        self.assertIn((3, "purpose_drift"), rules)
        self.assertIn((3, "personal_data_external_without_gate"), rules)
        self.assertIn((4, "override_without_reason"), rules)

    def test_recorder_refuses_broken_chain(self):
        import tempfile, json
        from dataclasses import asdict
        packets = demo_packets()
        packets[0].agent = "mallory"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "c.jsonl"
            path.write_text("".join(json.dumps(asdict(p)) + "\n" for p in packets))
            with self.assertRaises(ValueError):
                Recorder("a", path)


if __name__ == "__main__":
    unittest.main()
