# Architecture

We use RSA-2048 for signing and ECDH for session keys. MD5 is not used.
The gateway calls generateKeyPairSync with rsa in the examples below.

Quantum computers break RSA and ECC; we plan ML-KEM.
