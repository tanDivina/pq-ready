"""Contract test: merchants can verify webhooks signed by payments-service."""

from __future__ import annotations

import base64

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


@pytest.fixture(scope="module")
def keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def _sign(private_key, timestamp: str, body: str) -> str:
    raw = private_key.sign(f"{timestamp}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_valid_signature_verifies(keypair):
    private_key, public_key = keypair
    sig = _sign(private_key, "1765400000", '{"event":"payment.settled"}')
    raw = base64.urlsafe_b64decode(sig + "==")
    public_key.verify(raw, b'1765400000.{"event":"payment.settled"}', padding.PKCS1v15(), hashes.SHA256())


def test_tampered_body_fails(keypair):
    private_key, public_key = keypair
    sig = _sign(private_key, "1765400000", '{"event":"payment.settled"}')
    raw = base64.urlsafe_b64decode(sig + "==")
    with pytest.raises(InvalidSignature):
        public_key.verify(raw, b'1765400000.{"event":"payment.refunded"}', padding.PKCS1v15(), hashes.SHA256())
