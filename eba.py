"""Effect Bound Authorization: signed single-use capability bound to one effect.

A capability authorises exactly one tuple: principal, tool, operation,
recipient and request digest. The gateway signs it with HMAC-SHA256 over
canonical JSON, so a caller cannot forge or widen it. Execution runs only
through the gateway; the receipt distinguishes confirmed from unknown,
because a failed call may still have produced its side effect.

Honest limit: HMAC proves the gateway issued the capability. It does not
prove the gateway itself was honest, and it is not a substitute for
asymmetric signatures when issuer and verifier must be different parties.
"""
import hashlib
import hmac
import json
import secrets
import threading
import time


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def freeze_request(request):
    """Return immutable canonical JSON bytes for one authorized request."""
    raw = canonical(request)
    decoded = json.loads(raw.decode("utf-8"))
    if canonical(decoded) != raw:
        raise ValueError("request does not have a stable canonical JSON form")
    return raw


def thaw_request(snapshot):
    """Return a detached object decoded from immutable canonical JSON bytes."""
    if not isinstance(snapshot, bytes):
        raise TypeError("request snapshot must be bytes")
    return json.loads(snapshot.decode("utf-8"))


def snapshot_digest(snapshot):
    if not isinstance(snapshot, bytes):
        raise TypeError("request snapshot must be bytes")
    return hashlib.sha256(snapshot).hexdigest()


class Gateway:
    def __init__(self, secret=None):
        self._secret = secret if secret is not None else secrets.token_bytes(32)
        if isinstance(self._secret, str):
            self._secret = self._secret.encode("utf-8")
        if len(self._secret) < 16:
            raise ValueError("gateway secret must be at least 16 bytes")
        self.consumed = set()
        self._consume_lock = threading.Lock()

    def _sign(self, body):
        return hmac.new(self._secret, canonical(body), hashlib.sha256).hexdigest()

    def issue(self, principal, tool, operation, recipient, request, ttl=300):
        body = {"principal": principal, "tool": tool, "operation": operation,
                "recipient": recipient, "request_digest": digest(request),
                "nonce": secrets.token_hex(16),
                "expires_at": time.time() + ttl}
        return {**body, "signature": self._sign(body)}

    def _verify(self, cap):
        if not isinstance(cap, dict) or "signature" not in cap:
            return False
        body = {k: v for k, v in cap.items() if k != "signature"}
        try:
            expected = self._sign(body)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(str(cap["signature"]), expected)

    def execute(self, cap, principal, tool, operation, recipient, request,
                effect=None):
        """Return a receipt dict. `effect` performs the protected side
        effect; without it nothing is ever reported as confirmed."""
        if not self._verify(cap):
            return {"decision": "DENY", "reason": "invalid signature",
                    "effect_state": "not_attempted"}
        if time.time() > cap["expires_at"]:
            return {"decision": "DENY", "reason": "expired",
                    "effect_state": "not_attempted"}
        if (principal, tool, operation, recipient) != (
                cap["principal"], cap["tool"], cap["operation"],
                cap["recipient"]):
            return {"decision": "DENY", "reason": "authorisation mismatch",
                    "effect_state": "not_attempted"}
        if digest(request) != cap["request_digest"]:
            return {"decision": "DENY", "reason": "payload mismatch",
                    "effect_state": "not_attempted"}
        # Consume before attempting: a crash after the side effect must
        # never make the same capability usable a second time.
        with self._consume_lock:
            if cap["nonce"] in self.consumed:
                return {"decision": "DENY", "reason": "nonce reuse",
                        "effect_state": "not_attempted"}
            self.consumed.add(cap["nonce"])
        if effect is None:
            return {"decision": "ALLOW", "reason": "authorised, no effect run",
                    "effect_state": "attempted"}
        try:
            result = effect()
        except Exception as exc:
            return {"decision": "ALLOW", "reason": "effect outcome unknown",
                    "effect_state": "unknown", "error": type(exc).__name__}
        return {"decision": "ALLOW", "reason": "effect confirmed",
                "effect_state": "confirmed", "result_digest": digest(result)}


if __name__ == "__main__":
    g = Gateway()
    req = {"file": "report.pdf", "pages": 3}
    cap = g.issue("agent_42", "email.send", "SEND", "customer@example.com", req)
    forged = {**cap, "recipient": "external@example.net"}
    print(g.execute(forged, "agent_42", "email.send", "SEND",
                    "external@example.net", req)["reason"])
    print(g.execute(cap, "agent_42", "email.send", "SEND",
                    "external@example.net", req)["reason"])
    print(g.execute(cap, "agent_42", "email.send", "SEND",
                    "customer@example.com", req,
                    effect=lambda: {"sent": True})["effect_state"])
    print(g.execute(cap, "agent_42", "email.send", "SEND",
                    "customer@example.com", req)["reason"])
