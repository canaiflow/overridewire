import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eba import Gateway  # noqa: E402

REQ = {"file": "report.pdf", "pages": 3}
ARGS = ("agent_42", "email.send", "SEND", "customer@example.com")


class TestEffectBoundAuthorization(unittest.TestCase):
    def setUp(self):
        self.g = Gateway(secret=b"test-secret-at-least-16-bytes")
        self.cap = self.g.issue(*ARGS, REQ)

    def test_forged_recipient_is_denied(self):
        forged = {**self.cap, "recipient": "external@example.net"}
        r = self.g.execute(forged, "agent_42", "email.send", "SEND",
                           "external@example.net", REQ)
        self.assertEqual((r["decision"], r["reason"]),
                         ("DENY", "invalid signature"))

    def test_unsigned_capability_is_denied(self):
        unsigned = {k: v for k, v in self.cap.items() if k != "signature"}
        r = self.g.execute(unsigned, *ARGS, REQ)
        self.assertEqual(r["decision"], "DENY")

    def test_recipient_swap_after_approval_is_denied_and_not_consumed(self):
        r = self.g.execute(self.cap, "agent_42", "email.send", "SEND",
                           "external@example.net", REQ)
        self.assertEqual(r["reason"], "authorisation mismatch")
        ok = self.g.execute(self.cap, *ARGS, REQ, effect=lambda: {"sent": True})
        self.assertEqual(ok["effect_state"], "confirmed")

    def test_payload_change_is_denied(self):
        r = self.g.execute(self.cap, *ARGS, {"file": "other.pdf", "pages": 3})
        self.assertEqual(r["reason"], "payload mismatch")

    def test_single_use(self):
        self.g.execute(self.cap, *ARGS, REQ, effect=lambda: {"sent": True})
        r = self.g.execute(self.cap, *ARGS, REQ, effect=lambda: {"sent": True})
        self.assertEqual(r["reason"], "nonce reuse")

    def test_expired_is_denied(self):
        cap = self.g.issue(*ARGS, REQ, ttl=-1)
        self.assertEqual(self.g.execute(cap, *ARGS, REQ)["reason"], "expired")

    def test_failed_effect_is_unknown_and_still_consumed(self):
        def boom():
            raise RuntimeError("connection lost after send")
        r = self.g.execute(self.cap, *ARGS, REQ, effect=boom)
        self.assertEqual(r["effect_state"], "unknown")
        again = self.g.execute(self.cap, *ARGS, REQ, effect=lambda: {"sent": True})
        self.assertEqual(again["reason"], "nonce reuse")

    def test_concurrent_replay_executes_capability_once(self):
        from concurrent.futures import ThreadPoolExecutor

        def call(_):
            return self.g.execute(self.cap, *ARGS, REQ,
                                  effect=lambda: {"sent": True})

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(call, range(40)))
        self.assertEqual(sum(r["effect_state"] == "confirmed" for r in results), 1)
        self.assertEqual(sum(r["reason"] == "nonce reuse" for r in results), 39)

    def test_no_effect_callable_never_claims_confirmed(self):
        r = self.g.execute(self.cap, *ARGS, REQ)
        self.assertEqual(r["effect_state"], "attempted")


if __name__ == "__main__":
    unittest.main()
