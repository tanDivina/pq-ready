import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, x25519
from Crypto.Cipher import DES3, AES

# RSA is mentioned in this comment but nothing should fire for prose like this.


def make_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    sig_key = ec.generate_private_key(ec.SECP384R1())
    return priv, sig_key


def encrypt_for_bank(pub, data):
    return pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))


def agree():
    return x25519.X25519PrivateKey.generate()


def cache_key(s):
    return hashlib.md5(s.encode(), usedforsecurity=False).hexdigest()


def fingerprint(s):
    return hashlib.sha1(s).hexdigest()


def old_cipher(key):
    return DES3.new(key, DES3.MODE_CBC)


def ecb(key):
    return AES.new(key, AES.MODE_ECB)


def token(payload, key):
    import jwt
    return jwt.encode(payload, key, algorithm="ES256")
