import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gateway import EnforcementGateway, HumanGateIssuer, HumanGateVerifier

GATEWAY_SECRET = b"g" * 32
HUMAN_GATE_SECRET = b"h" * 32
REQUEST = {"file": "report.pdf"}


def make():
    sent = []
    issuer = HumanGateIssuer(HUMAN_GATE_SECRET)
    gateway = EnforcementGateway(
        GATEWAY_SECRET,
        human_gate_verifier=HumanGateVerifier(HUMAN_GATE_SECRET),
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


def run(gateway, human_decision=None, request=REQUEST, policy=lambda *args: True):
    return gateway.run(
        "agent", "email.send", "SEND", "a@example.com", request,
        human_decision=human_decision, policy=policy,
    )


def test_unregistered_tool_denied():
    gateway, issuer, sent = make()
    result = gateway.run(
        "agent", "shell.exec", "RUN", "host", {},
        human_decision=decision(issuer),
    )
    assert result["decision"] == "DENY" and sent == []


def test_duplicate_tool_registration_is_rejected():
    gateway, _, _ = make()
    try:
        gateway.register("email.send", lambda recipient, request: {"sent": True})
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate registration was accepted")


def test_policy_requires_literal_true_and_denies_truthy_values():
    gateway, issuer, sent = make()
    approved = decision(issuer)
    for value in (False, None, "true", 1, {"allowed": True}):
        denied = run(
            gateway, human_decision=approved,
            policy=lambda *args, value=value: value,
        )
        assert denied["decision"] == "DENY"
        assert denied["reason"] == "policy"
        assert sent == []
    allowed = run(gateway, human_decision=approved, policy=lambda *args: True)
    assert allowed["effect_state"] == "confirmed" and len(sent) == 1


def test_declaration_omits_raw_recipient():
    gateway, issuer, _ = make()
    run(gateway, human_decision=decision(issuer))
    declaration = next(p for p in gateway.packets if p["kind"] == "DECLARE")
    assert "recipient" not in declaration
    assert len(declaration["recipient_ref"]) == 64
    assert "a@example.com" not in str(gateway.packets)


def test_boolean_is_not_human_approval():
    gateway, _, sent = make()
    result = run(gateway, human_decision=True)
    assert result["reason"] == "human gate decision missing" and sent == []


def test_sensitive_without_human_decision_denied():
    gateway, _, sent = make()
    result = run(gateway)
    assert result["reason"] == "human gate decision missing" and sent == []


def test_forged_approver_or_reason_denied():
    gateway, issuer, sent = make()
    forged = {**decision(issuer), "approver_id": "chief-executive",
              "reason": "Trust me."}
    result = run(gateway, human_decision=forged)
    assert result["reason"] == "human gate signature invalid" and sent == []


def test_expired_human_decision_denied():
    gateway, issuer, sent = make()
    result = run(gateway, human_decision=decision(issuer, ttl=-1))
    assert result["reason"] == "human gate decision expired" and sent == []


def test_payload_swap_after_approval_denied():
    gateway, issuer, sent = make()
    result = run(
        gateway,
        human_decision=decision(issuer),
        request={"file": "salary-list.xlsx"},
    )
    assert result["reason"] == "human gate payload mismatch" and sent == []


def test_approved_effect_runs_once_and_decision_cannot_replay():
    gateway, issuer, sent = make()
    approved = decision(issuer)
    first = run(gateway, human_decision=approved)
    second = run(gateway, human_decision=approved)
    assert first["effect_state"] == "confirmed" and len(sent) == 1
    assert second["reason"] == "human gate decision reuse"
    assert gateway.verify_chain()
    gate_packets = [p for p in gateway.packets if p["kind"] == "HUMAN_GATE"]
    assert gate_packets[0]["approver_id"] == "approver-17"
    assert "reason" not in gate_packets[0]
    assert len(gate_packets[0]["reason_digest"]) == 64


def test_policy_error_fails_closed_without_consuming_decision():
    gateway, issuer, sent = make()
    approved = decision(issuer)

    def boom(*args):
        raise RuntimeError("down")

    denied = run(gateway, human_decision=approved, policy=boom)
    allowed = run(gateway, human_decision=approved)
    assert denied["decision"] == "DENY"
    assert allowed["effect_state"] == "confirmed" and len(sent) == 1


def test_issuer_requires_accountability_fields():
    _, issuer, _ = make()
    try:
        decision(issuer, reason="  ")
    except ValueError:
        pass
    else:
        raise AssertionError("empty reason was accepted")


def test_missing_policy_denies_without_consuming_decision():
    gateway, issuer, sent = make()
    approved = decision(issuer)
    denied = run(gateway, human_decision=approved, policy=None)
    assert denied["decision"] == "DENY"
    assert denied["reason"] == "policy missing"
    assert sent == []
    allowed = run(gateway, human_decision=approved, policy=lambda *args: True)
    assert allowed["decision"] == "ALLOW"
    assert allowed["effect_state"] == "confirmed" and len(sent) == 1


def test_request_snapshot_survives_policy_mutation_of_caller_and_copy():
    gateway, issuer, sent = make()
    original = {"file": "report.pdf", "metadata": {"tags": ["approved"]}}
    expected_snapshot = {"file": "report.pdf", "metadata": {"tags": ["approved"]}}
    approved = decision(issuer, request=original)

    def policy(principal, tool, operation, recipient, policy_request):
        assert policy_request is not original
        original["file"] = "attacker-controlled.pdf"
        policy_request["metadata"]["tags"].append("policy-mutated")
        return True

    result = run(
        gateway, human_decision=approved, request=original, policy=policy
    )
    assert result["effect_state"] == "confirmed"
    assert original["file"] == "attacker-controlled.pdf"
    assert sent[0][1] == expected_snapshot
    assert sent[0][1] is not original
    assert sent[0][1]["metadata"] is not original["metadata"]
