#if canImport(Security)
import Crypto
import Foundation
import Security

/// Security.framework operations on the PKCS#1 keys used by the SSH codecs.
enum AppleRSA: RSABackend {
    // Security accepts smaller compatibility keys than the public SSH generator,
    // but its upper limit is lower than OpenSSH's 16,384 bits.
    static let supportedBitSizes = 512...8192

    static func generatePrivateKey(bitSize: Int) throws -> Insecure.RSA.PrivateKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: bitSize,
            kSecAttrIsPermanent: false,
            // Use the same implementation as iOS on macOS, including for legacy sizes.
            kSecUseDataProtectionKeychain: true
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else {
            throw SSHKeyError.generationFailed("Security could not generate a \(bitSize)-bit RSA key")
        }
        guard var der = SecKeyCopyExternalRepresentation(key, nil) as Data? else {
            throw SSHKeyError.generationFailed("Security could not export the RSA private key")
        }
        defer { der.resetBytes(in: der.indices) }
        let privateKey = try Insecure.RSA.PrivateKey(pkcs1DERRepresentation: der)
        guard privateKey.bitSize == bitSize, privateKey.e == 65537 else {
            throw SSHKeyError.generationFailed("Security returned unexpected RSA key parameters")
        }
        return privateKey
    }

    static func sign(
        _ message: Data,
        with privateKey: Insecure.RSA.PrivateKey,
        hashAlgorithm: Insecure.RSA.HashAlgorithm
    ) throws -> Data {
        var der = try privateKey.pkcs1DERRepresentation()
        defer { der.resetBytes(in: der.indices) }
        guard let key = makeKey(der, keyClass: kSecAttrKeyClassPrivate),
              let signature = SecKeyCreateSignature(key, hashAlgorithm.signatureAlgorithm, message as CFData, nil)
        else {
            throw SSHKeyError.invalidKeyData
        }
        return signature as Data
    }

    static func verify(
        _ signature: Data,
        for message: Data,
        with publicKey: Insecure.RSA.PublicKey,
        hashAlgorithm: Insecure.RSA.HashAlgorithm
    ) -> Bool {
        guard let der = try? publicKey.pkcs1DERRepresentation(),
              let key = makeKey(der, keyClass: kSecAttrKeyClassPublic)
        else {
            return false
        }
        return SecKeyVerifySignature(key, hashAlgorithm.signatureAlgorithm, message as CFData, signature as CFData, nil)
    }

    private static func makeKey(_ der: Data, keyClass: CFString) -> SecKey? {
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: keyClass]
        return SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil)
    }
}

private extension Insecure.RSA.HashAlgorithm {
    var signatureAlgorithm: SecKeyAlgorithm {
        switch self {
        case .sha1: .rsaSignatureMessagePKCS1v15SHA1
        case .sha256: .rsaSignatureMessagePKCS1v15SHA256
        case .sha384: .rsaSignatureMessagePKCS1v15SHA384
        case .sha512: .rsaSignatureMessagePKCS1v15SHA512
        }
    }
}
#endif
