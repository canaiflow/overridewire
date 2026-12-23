import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gateway import EnforcementGateway
from human_gate_ed25519 import (
    Ed25519HumanGateIssuer,
    Ed25519HumanGateVerifier,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)

SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
REQUEST = {"file": "report.pdf"}


def test_rfc8032_vector():
    # RFC 8032 TEST 1: empty message.
    public = ed25519_public_key(SEED)
    assert public.hex() == (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = ed25519_sign(SEED, b"")
    assert signature.hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_verify(public, b"", signature)
    assert not ed25519_verify(public, b"x", signature)


def make():
    sent = []
    issuer = Ed25519HumanGateIssuer(SEED)
    gateway = EnforcementGateway(
        b"gateway-secret-at-least-16-bytes",
        human_gate_verifier=Ed25519HumanGateVerifier(issuer.public_key),
    )
    gateway.register(
        "email.send",
        lambda recipient, request: sent.append((recipient, request)) or {"sent": True},
        sensitive=True,
    )
    return gateway, issuer, sent


def decision(issuer, **overrides):
    values = {
        "approver_id": "approver-17",
        "principal": "agent",
        "tool": "email.send",
        "operation": "SEND",
        "recipient": "a@example.com",
        "request": REQUEST,
        "purpose": "customer reporting",
        "reason": "Recipient and payload checked against the ticket.",
    }
    values.update(overrides)
    return issuer.issue(**values)


def run(gateway, human_decision=None, request=REQUEST):
    return gateway.run("agent", "email.send", "SEND", "a@example.com",
                       request, human_decision=human_decision, policy=lambda *args: True)


def test_valid_decision_runs_effect_once():
    gateway, issuer, sent = make()
    approved = decision(issuer)
    assert run(gateway, approved)["decision"] == "ALLOW"
    assert sent == [("a@example.com", REQUEST)]
    replay = run(gateway, approved)
    assert replay["reason"] == "human gate decision reuse"
    assert len(sent) == 1
    assert gateway.verify_chain()


def test_verifier_cannot_forge_with_public_key_only():
    gateway, issuer, sent = make()
    forged = {**decision(issuer), "approver_id": "chief-executive",
              "reason": "Trust me."}
    result = run(gateway, forged)
    assert result["reason"] == "human gate signature invalid"
    assert sent == []


def test_other_key_and_payload_swap_denied():
    gateway, issuer, sent = make()
    attacker = Ed25519HumanGateIssuer(b"\x01" * 32)
    assert run(gateway, decision(attacker))["reason"] == \
        "human gate signature invalid"
    swapped = run(gateway, decision(issuer), request={"file": "salaries.pdf"})
    assert swapped["reason"] == "human gate payload mismatch"
    assert sent == []


def test_expired_decision_denied():
    gateway, issuer, sent = make()
    result = run(gateway, decision(issuer, ttl=-1))
    assert result["reason"] == "human gate decision expired"
    assert sent == []


def test_concurrent_identical_decision_is_consumed_once():
    import time
    from concurrent.futures import ThreadPoolExecutor

    issuer = Ed25519HumanGateIssuer(SEED)
    verifier = Ed25519HumanGateVerifier(issuer.public_key)
    approved = decision(issuer)
    workers = 40

    class ContendedSet(set):
        def __contains__(self, value):
            # Release the GIL in the check/add window to exercise atomicity.
            time.sleep(0.01)
            return super().__contains__(value)

    verifier.consumed = ContendedSet()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(
            lambda _: verifier.verify_and_consume(
                approved, "agent", "email.send", "SEND",
                "a@example.com", REQUEST),
            range(workers),
        ))

    assert sum(1 for accepted, _ in results if accepted) == 1
    assert sum(1 for accepted, reason in results
               if not accepted and reason == "human gate decision reuse") == workers - 1
