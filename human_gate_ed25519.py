"""Asymmetric human gate: the gateway can verify, it cannot forge.

The HMAC gate in gateway.py shares one secret between issuer and verifier,
so whoever can verify a human decision can also mint one. Here the human
gate service holds an Ed25519 private seed and the gateway holds only the
public key. A compromised gateway can check decisions and still cannot
create one. Decisions keep the same shape and the same verify_and_consume
interface, so EnforcementGateway accepts this verifier unchanged.

Prototype limits, stated plainly: this is a dependency-free pure-Python
Ed25519 (RFC 8032) implementation. It is not constant-time and the private
seed is just bytes in memory. Production belongs on an audited library
with the key in an HSM or the approver's authenticator. What this module
proves is the trust split, not production key custody. It also does not
change the gateway's own HMAC capability issuance in eba.py.
"""
import hashlib
import secrets
import threading
import time

from eba import canonical, digest

# --- Ed25519 core (RFC 8032) -------------------------------------------------
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point not on curve")
    if x & 1:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = [_xrecover(_BY), _BY]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return [x3, y3]


def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y):
    return y.to_bytes(32, "little")


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    if y >= _Q:
        raise ValueError("point encoding out of range")
    x = _xrecover(y)
    if x & 1 != ((s[31] >> 7) & 1):
        x = _Q - x
    return [x, y]


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _secret_scalar(seed):
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i for i in range(3, 254)
                       if (h[i // 8] >> (i % 8)) & 1)
    return h, a


def ed25519_public_key(seed):
    """32-byte private seed -> 32-byte public key."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    _, a = _secret_scalar(bytes(seed))
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(seed, message):
    seed = bytes(seed)
    h, a = _secret_scalar(seed)
    public = _encodepoint(_scalarmult(_B, a))
    r = _hint(h[32:] + message)
    R = _scalarmult(_B, r)
    S = (r + _hint(_encodepoint(R) + public + message) * a) % _L
    return _encodepoint(R) + _encodeint(S)


def _is_small_order(point):
    return _scalarmult(point,8)==[0,1]


def ed25519_verify(public_key, message, signature):
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        R = _decodepoint(signature[:32])
        A = _decodepoint(bytes(public_key))
        if _is_small_order(A) or _is_small_order(R):
            return False
        S = _decodeint(signature[32:])
        if S >= _L:
            return False
        h = _hint(signature[:32] + bytes(public_key) + message)
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except (ValueError, TypeError):
        return False


# --- Human gate issuer / verifier --------------------------------------------
class Ed25519HumanGateIssuer:
    """Holds the private seed. This side never runs inside the gateway."""

    def __init__(self, seed):
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        self._seed = bytes(seed)
        self.public_key = ed25519_public_key(self._seed)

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
        signature = ed25519_sign(self._seed, canonical(body))
        return {**body, "signature": signature.hex()}


class Ed25519HumanGateVerifier:
    """Holds only the public key: verifies and consumes, cannot issue."""

    def __init__(self, public_key):
        if not isinstance(public_key, (bytes, bytearray)) \
                or len(public_key) != 32:
            raise ValueError("public_key must be 32 bytes")
        self._public_key = bytes(public_key)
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
            signature = bytes.fromhex(str(decision["signature"]))
            message = canonical(body)
        except (TypeError, ValueError):
            return False, "human gate decision malformed"
        if not ed25519_verify(self._public_key, message, signature):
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
        # Signature and binding checks may run concurrently; consumption is atomic.
        with self._consume_lock:
            if decision["decision_id"] in self.consumed:
                return False, "human gate decision reuse"
            self.consumed.add(decision["decision_id"])
        return True, "human gate decision accepted"
