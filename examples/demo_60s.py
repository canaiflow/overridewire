"""60-second OverrideWire demo: the agent asks, it never acts alone.

Run from the repo root:  python3 examples/demo_60s.py
Four scenes, no network, no dependencies:
  1. No policy            -> DENY (default deny means default deny)
  2. Policy, no human     -> DENY (a boolean is not approval)
  3. Policy + named human -> ALLOW, exactly once
  4. Same approval again  -> DENY (single use, replay is dead)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gateway import EnforcementGateway, HumanGateIssuer, HumanGateVerifier

SECRET = b"demo-secret-at-least-16-bytes"
REQUEST = {"file": "report.pdf"}


def main():
    sent = []
    issuer = HumanGateIssuer(SECRET)
    gateway = EnforcementGateway(
        SECRET, human_gate_verifier=HumanGateVerifier(SECRET))
    gateway.register(
        "email.send",
        lambda recipient, request: sent.append(recipient) or {"sent": True},
        sensitive=True)

    def policy(principal, tool, operation, recipient, request):
        return recipient.endswith("@example.com")

    def run(**kwargs):
        return gateway.run("agent", "email.send", "SEND", "a@example.com",
                           REQUEST, **kwargs)

    approval = issuer.issue(
        "approver-17", "agent", "email.send", "SEND", "a@example.com",
        REQUEST, purpose="customer reporting",
        reason="Recipient and payload checked against the ticket.")

    scenes = [
        ("1. No policy at all", run(human_decision=approval)),
        ("2. Policy, agent claims human approved",
         run(human_decision=True, policy=policy)),
        ("3. Policy + named human, written reason",
         run(human_decision=approval, policy=policy)),
        ("4. Same approval replayed",
         run(human_decision=approval, policy=policy)),
    ]
    for title, result in scenes:
        print(f"{title}\n   -> {result['decision']}: {result['reason']}")
    print(f"\nEffect ran {len(sent)} time(s). Audit chain verifies: "
          f"{gateway.verify_chain()} ({len(gateway.packets)} packets)")
    assert len(sent) == 1 and gateway.verify_chain()


if __name__ == "__main__":
    main()
