import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from human_gate_ed25519 import (
    _B,
    _encodeint,
    _encodepoint,
    _scalarmult,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)

SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
IDENTITY = bytes([1]) + bytes(31)  # y=1, x=0: order 1


def test_identity_public_key_forgery_rejected():
    # Before the small-order check this verified for any message:
    # with A = identity, [h]A vanishes, so R = [S]B satisfies
    # [S]B = R + [h]A with no secret at all.
    s = 12345
    forged = _encodepoint(_scalarmult(_B, s)) + _encodeint(s)
    assert not ed25519_verify(IDENTITY, b"send the money", forged)


def test_small_order_r_rejected():
    public = ed25519_public_key(SEED)
    signature = IDENTITY + ed25519_sign(SEED, b"x")[32:]
    assert not ed25519_verify(public, b"x", signature)


def test_honest_signature_still_verifies():
    public = ed25519_public_key(SEED)
    signature = ed25519_sign(SEED, b"approve exactly this")
    assert ed25519_verify(public, b"approve exactly this", signature)
    assert not ed25519_verify(public, b"approve something else", signature)
