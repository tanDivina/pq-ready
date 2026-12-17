"""Key agreement for the legacy partner push channel (pre-TLS 1.3 gateway)."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_PARAMS = dh.generate_parameters(generator=2, key_size=2048)


def session_key(peer_public: dh.DHPublicKey) -> tuple[bytes, dh.DHPublicKey]:
    ours = _PARAMS.generate_private_key()
    shared = ours.exchange(peer_public)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"harbor-partner-v1").derive(shared)
    return key, ours.public_key()
