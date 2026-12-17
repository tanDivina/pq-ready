import CryptoKit

func makeKeys() {
    let signing = P256.Signing.PrivateKey()
    let agreement = Curve25519.KeyAgreement.PrivateKey()
    let digest = Insecure.MD5.hash(data: Data())
    print(signing, agreement, digest)
}
