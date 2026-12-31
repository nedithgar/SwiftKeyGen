#if canImport(Security)
import Foundation
import Security
import Testing
@testable import SwiftKeyGen

@Suite("Apple Security RSA interoperability", .tags(.integration, .rsa))
struct AppleRSAIntegrationTests {
    @Test("OpenSSH reimport preserves RSA signatures", arguments: [1024, 1032, 2048, 3072, 4096])
    func openSSHSignatures(bits: Int) throws {
        let key = try RSAKeyGenerator.generate(bits: bits, comment: "apple-rsa")
        #expect(key.privateKey.bitSize == bits)
        #expect(key.privateKey.e == 65537)
        let encoded = try OpenSSHPrivateKey.serialize(key: key)
        let restored = try #require(try OpenSSHPrivateKey.parse(data: encoded) as? RSAKey)
        #expect(restored.publicKeyData() == key.publicKeyData())

        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        let nativeKey = try #require(SecKeyCreateWithData(key.privateKeyData() as CFData, attributes as CFDictionary, nil))
        let message = Data("SSH interoperability".utf8)
        let algorithms: [(String, SecKeyAlgorithm)] = [
            ("ssh-rsa", .rsaSignatureMessagePKCS1v15SHA1),
            ("rsa-sha2-256", .rsaSignatureMessagePKCS1v15SHA256),
            ("rsa-sha2-512", .rsaSignatureMessagePKCS1v15SHA512)
        ]
        let publicKey = key.publicOnlyKey()
        #expect(publicKey.publicKeyData() == key.publicKeyData())
        #expect(publicKey.privateKeyData().isEmpty)
        #expect(publicKey.comment == key.comment)
        for (name, algorithm) in algorithms {
            let signature = try restored.signWithAlgorithm(data: message, algorithm: name)
            var decoder = SSHDecoder(data: signature)
            #expect(try decoder.decodeString() == name)
            let expected = try #require(SecKeyCreateSignature(nativeKey, algorithm, message as CFData, nil))
            #expect(try decoder.decodeData() == expected as Data)
            #expect(try publicKey.verify(signature: signature, for: message))
            #expect(try !publicKey.verify(signature: signature, for: Data()))
        }
    }

    @Test("Largest native RSA key signs and verifies", .tags(.slow))
    func maximumNativeSize() throws {
        #expect(AppleRSA.supportedBitSizes.upperBound == 8192)
        let key = try RSAKeyGenerator.generate(bits: 8192)
        #expect(key.privateKey.bitSize == 8192)
        let message = Data("8192-bit RSA".utf8)
        let signature = try key.sign(data: message)
        #expect(try key.verify(signature: signature, for: message))
    }
}
#endif
