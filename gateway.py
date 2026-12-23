"""Enforcement Gateway: no protected side effect passes without authority.

The agent never calls a tool directly. It declares intent, policy decides,
and sensitive effects additionally need a signed, effect-bound, single-use
human decision. A caller-supplied boolean is deliberately not authority:
the agent could set it itself. Only then does the gateway issue a single-use
capability and run the registered effect itself. Unregistered tools, missing
or invalid approval and policy errors all fail closed. Every step becomes a
hash-chained audit packet.

Prototype limit: issuer and verifier share an HMAC secret, so this proves
the decision came from whoever holds that secret, not the legal identity of
a named human. Production needs the signing key inside the human-gate
service and asymmetric verification at the gateway.
"""
import hashlib
import hmac
import secrets
import threading
import time

from eba import (Gateway, canonical, digest, freeze_request, thaw_request,
                  snapshot_digest)


def _secret_bytes(secret):
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("secret must be at least 16 bytes")
    return bytes(secret)


def _sign(secret, body):
    return hmac.new(secret, canonical(body), hashlib.sha256).hexdigest()


class HumanGateIssuer:
    """Issues one human decision for exactly one declared effect."""

    def __init__(self, secret):
        self._secret = _secret_bytes(secret)

    def issue(self, approver_id, principal, tool, operation, recipient,
              request, purpose, reason, ttl=300):
        for name, value in (("approver_id", approver_id),
                            ("purpose", purpose), ("reason", reason)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        now = time.time()
        body = {
            "decision_id": secrets.token_hex(16),
            "approver_id": approver_id,
            "principal": principal,
            "tool": tool,
            "operation": operation,
            "recipient": recipient,
            "request_digest": digest(request),
            "purpose": purpose,
            "reason": reason,
            "issued_at": now,
            "expires_at": now + ttl,
        }
        return {**body, "signature": _sign(self._secret, body)}


class HumanGateVerifier:
    """Verifies and consumes human decisions. It cannot issue them."""

    def __init__(self, secret):
        self._secret = _secret_bytes(secret)
        self.consumed = set()
        self._consume_lock = threading.Lock()

    def verify_and_consume(self, decision, principal, tool, operation,
                           recipient, request):
        if not isinstance(decision, dict):
            return False, "human gate decision missing"
        required = {
            "decision_id", "approver_id", "principal", "tool", "operation",
            "recipient", "request_digest", "purpose", "reason", "issued_at",
            "expires_at", "signature",
        }
        if set(decision) != required:
            return False, "human gate decision malformed"
        body = {k: v for k, v in decision.items() if k != "signature"}
        try:
            expected = _sign(self._secret, body)
        except (TypeError, ValueError):
            return False, "human gate decision malformed"
        if not hmac.compare_digest(str(decision["signature"]), expected):
            return False, "human gate signature invalid"
        try:
            expired = time.time() > float(decision["expires_at"])
        except (TypeError, ValueError):
            return False, "human gate decision malformed"
        if expired:
            return False, "human gate decision expired"
        if (principal, tool, operation, recipient) != (
                decision["principal"], decision["tool"],
                decision["operation"], decision["recipient"]):
            return False, "human gate effect mismatch"
        if digest(request) != decision["request_digest"]:
            return False, "human gate payload mismatch"
        if not all(isinstance(decision[k], str) and decision[k].strip()
                   for k in ("approver_id", "purpose", "reason")):
            return False, "human gate accountability fields missing"
        # Consume before the effect: an unknown outcome must not make the
        # same human decision reusable.
        with self._consume_lock:
            if decision["decision_id"] in self.consumed:
                return False, "human gate decision reuse"
            self.consumed.add(decision["decision_id"])
        return True, "human gate decision accepted"


class EnforcementGateway:
    def __init__(self, secret, human_gate_verifier=None):
        self._audit_secret = _secret_bytes(secret)
        self._eba = Gateway(secret=self._audit_secret)
        self._human_gate = human_gate_verifier
        self._tools = {}
        self.packets = []
        self._prev = "0" * 64

    def register(self, tool, effect, sensitive=False):
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool must be a non-empty string")
        if not callable(effect):
            raise TypeError("effect must be callable")
        if not isinstance(sensitive, bool):
            raise TypeError("sensitive must be a bool")
        if tool in self._tools:
            raise ValueError(f"tool already registered: {tool}")
        self._tools[tool] = {"effect": effect, "sensitive": sensitive}

    def _packet(self, kind, data):
        body = {"seq": len(self.packets) + 1, "kind": kind, "ts": time.time(),
                "prev": self._prev, **data}
        body["hash"] = hashlib.sha256(canonical(body)).hexdigest()
        self._prev = body["hash"]
        self.packets.append(body)
        return body

    def _deny(self, reason):
        self._packet("DENY", {"reason": reason})
        return {"decision": "DENY", "reason": reason,
                "effect_state": "not_attempted"}

    def run(self, principal, tool, operation, recipient, request,
            human_decision=None, policy=None):
        # The immutable bytes are the sole request authority for this run.
        # Callbacks receive detached JSON copies, never the caller's object.
        try:
            request_snapshot = freeze_request(request)
            request_digest = snapshot_digest(request_snapshot)
        except (TypeError, ValueError, UnicodeError, RecursionError):
            return self._deny("request malformed")

        recipient_ref = hmac.new(
            self._audit_secret, str(recipient).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        self._packet("DECLARE", {"principal": principal, "tool": tool,
                                 "operation": operation,
                                 "recipient_ref": recipient_ref,
                                 "request_digest": request_digest})
        entry = self._tools.get(tool)
        if entry is None:
            return self._deny("unregistered tool")

        # Missing policy is not permission. Only the literal bool True grants.
        if policy is None:
            return self._deny("policy missing")
        try:
            allowed = policy(
                principal, tool, operation, recipient,
                thaw_request(request_snapshot)
            ) is True
        except Exception:
            allowed = False
        if not allowed:
            return self._deny("policy")

        if entry["sensitive"]:
            if self._human_gate is None:
                return self._deny("human gate verifier missing")
            accepted, reason = self._human_gate.verify_and_consume(
                human_decision, principal, tool, operation, recipient,
                thaw_request(request_snapshot))
            if not accepted:
                return self._deny(reason)
            # Evidence without copying the free-text reason into every audit
            # packet: identity, purpose and a digest that binds the record.
            self._packet("HUMAN_GATE", {
                "decision_id": human_decision["decision_id"],
                "approver_id": human_decision["approver_id"],
                "purpose": human_decision["purpose"],
                "reason_digest": digest(human_decision["reason"]),
                "expires_at": human_decision["expires_at"],
            })

        cap = self._eba.issue(
            principal, tool, operation, recipient,
            thaw_request(request_snapshot))
        self._packet("AUTHZ_DECISION", {"nonce": cap["nonce"]})
        receipt = self._eba.execute(
            cap, principal, tool, operation, recipient,
            thaw_request(request_snapshot),
            effect=lambda: entry["effect"](
                recipient, thaw_request(request_snapshot)))
        self._packet("EFFECT_RECEIPT", {"decision": receipt["decision"],
                                        "effect_state": receipt["effect_state"]})
        return receipt

    def verify_chain(self):
        prev = "0" * 64
        for packet in self.packets:
            body = {k: v for k, v in packet.items() if k != "hash"}
            if packet["prev"] != prev:
                return False
            if hashlib.sha256(canonical(body)).hexdigest() != packet["hash"]:
                return False
            prev = packet["hash"]
        return True


class CoverageAudit:
    """Audit helper that lists routes declared to bypass the gateway."""

    def __init__(self, gateway):
        self.gateway = gateway
        self.routes = []

    def declare_route(self, name, via_gateway):
        self.routes.append({"route": name, "via_gateway": bool(via_gateway)})

    def bypasses(self):
        return [r["route"] for r in self.routes if not r["via_gateway"]]

    def report(self):
        bypasses = self.bypasses()
        return {"covered": not bypasses, "bypass_routes": bypasses,
                "registered_tools": sorted(self.gateway._tools)}
