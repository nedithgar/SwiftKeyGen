#if canImport(Security)
import Crypto
import Foundation
import Security
import Testing
@testable import SwiftKeyGen

@Suite("Swift RSA interoperability with Apple Security", .tags(.integration, .rsa))
struct RSAInteroperabilityIntegrationTests {
    @Test("Security imports Swift keys and agrees on signatures", arguments: [2048, 3072, 4096])
    func swiftKey(bits: Int) throws {
        let key = RSAKey(privateKey: try Insecure.RSA.Portable.generatePrivateKey(bitSize: bits))
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        let nativeKey = try #require(SecKeyCreateWithData(key.privateKeyData() as CFData, attributes as CFDictionary, nil))
        #expect(SecKeyGetBlockSize(nativeKey) * 8 == bits)
        try checkSignatures(key, nativeKey: nativeKey)
    }

    @Test("Swift signs with an Apple key after PKCS#1 and OpenSSH import")
    func appleKey() throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048,
            kSecAttrIsPermanent: false, kSecUseDataProtectionKeychain: true
        ]
        let nativeKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let der = try #require(SecKeyCopyExternalRepresentation(nativeKey, nil)) as Data
        let pem = """
        -----BEGIN RSA PRIVATE KEY-----
        \(der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))
        -----END RSA PRIVATE KEY-----
        """
        let parsed = try PEMParser.parseRSAPrivateKey(pem)
        let exported = try OpenSSHPrivateKey.serialize(key: parsed)
        let restored = try #require(try OpenSSHPrivateKey.parse(data: exported) as? RSAKey)
        #expect(restored.publicKeyData() == parsed.publicKeyData())
        try checkSignatures(restored, nativeKey: nativeKey)
    }

    private func checkSignatures(_ key: RSAKey, nativeKey: SecKey) throws {
        let message = Data("SwiftKeyGen interoperability".utf8)
        let algorithms: [(Insecure.RSA.HashAlgorithm, SecKeyAlgorithm)] = [
            (.sha1, .rsaSignatureMessagePKCS1v15SHA1),
            (.sha256, .rsaSignatureMessagePKCS1v15SHA256),
            (.sha384, .rsaSignatureMessagePKCS1v15SHA384),
            (.sha512, .rsaSignatureMessagePKCS1v15SHA512)
        ]
        let nativePublicKey = try #require(SecKeyCopyPublicKey(nativeKey))
        for (hash, algorithm) in algorithms {
            let reference = try #require(SecKeyCreateSignature(nativeKey, algorithm, message as CFData, nil)) as Data
            let signature = try Insecure.RSA.Portable.sign(message, with: key.privateKey, hashAlgorithm: hash)
            #expect(signature == reference)
            #expect(SecKeyVerifySignature(nativePublicKey, algorithm, message as CFData, signature as CFData, nil))
            #expect(Insecure.RSA.Portable.verify(reference, for: message, with: key.privateKey.publicKey, hashAlgorithm: hash))
            #expect(try Insecure.RSA.sign(message, with: key.privateKey, hashAlgorithm: hash) == reference)
            #expect(try Insecure.RSA.verify(signature, for: message, with: key.privateKey.publicKey, hashAlgorithm: hash))
        }
    }
}
#endif
