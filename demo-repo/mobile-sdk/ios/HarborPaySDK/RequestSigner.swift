import Foundation
import Security

/// Signs SDK requests with a device-bound key held in the Secure Enclave.
public final class RequestSigner {
    private let tag = "com.harborpay.sdk.device-key".data(using: .utf8)!

    public init() {}

    public func deviceKey() throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
            ],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    public func sign(_ body: Data, with key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, body as CFData, &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        return signature as Data
    }
}
