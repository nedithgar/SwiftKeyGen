import Crypto
import Foundation
import Testing
@testable import SwiftKeyGen

@Suite("RSA backend selection and SSH compatibility", .tags(.unit, .rsa))
struct RSABackendUnitTests {
    @Test("Use the platform backend through the native limit", arguments: [512, 1024, 1032, 2048, 3072, 4096, 8192])
    func platformBackend(bits: Int) {
        #if canImport(Security)
        let expected = AppleRSA.self
        #else
        let expected = Insecure.RSA.Portable.self
        #endif
        #expect(ObjectIdentifier(Insecure.RSA.backend(for: bits)) == ObjectIdentifier(expected))
    }

    @Test("Use Swift above the native limit", arguments: [8200, 12_288, 16_384])
    func portableBackend(bits: Int) {
        #expect(ObjectIdentifier(Insecure.RSA.backend(for: bits)) == ObjectIdentifier(Insecure.RSA.Portable.self))
    }

    @Test("Reject invalid generation sizes on both sides of the cutoff", arguments: [8191, 8193, 8199, 16_392])
    func invalidSize(bits: Int) {
        #expect(throws: SSHKeyError.self) { try RSAKeyGenerator.generate(bits: bits) }
        #expect(throws: SSHKeyError.self) { try Insecure.RSA.generateKeyPair(bitSize: bits) }
    }

    @Test("Both key types reject extra bytes after an SSH signature")
    func signatureEnvelope() throws {
        let key = try RSAKeyGenerator.generate(bits: 1024)
        let message = Data("SSH signature envelope".utf8)
        let signature = try key.sign(data: message)
        let publicKey = key.publicOnlyKey()
        #expect(try key.verify(signature: signature, for: message))
        #expect(try publicKey.verify(signature: signature, for: message))
        let extended = signature + Data([0])
        #expect(try !key.verify(signature: extended, for: message))
        #expect(try !publicKey.verify(signature: extended, for: message))
    }

    @Test("SSH signatures may omit leading zero bytes but may not exceed the modulus width")
    func signatureWidth() throws {
        // Fixed RSA-SHA256 signature generated with Node's crypto.sign (OpenSSL).
        let modulus = try #require(Data(base64Encoded:
            "1fxfC5OVSS3Dd3keYB7ur3SFTPq8OrHPCvqya0ixQM4aGLmCtBvmscQfJK+1vBTPYcsj2mKijW/ENTocPUXEVaJsgvc4" +
            "23lhn49G4Wn0ZGUBR/oRigz7QJhHufLovEQnXBq+FjanPSYS6WMb86k3DDCDw8B4bCOwSNrzSpFI7Kc="
        ))
        let signature = try #require(Data(base64Encoded:
            "AETY0v0lS+gigA16ZCgEFLrbewNdUbcidCE2uCklV2s4uxCirKy/ZfZMi88GgysnfdjcWWmpLLJ7D+1qnTgHTB152PiX" +
            "JRDoAdQ6so44CqXJl9TJMycfbP+tJ0l+lyWFBR9hf3hAShdZrYs/Be3kDQUJXGgzkWWwwd7+0aeB6nw="
        ))
        let key = try Insecure.RSA.PublicKey(modulus: modulus, exponent: Data([1, 0, 1]))
        let message = Data("SwiftKeyGen OpenSSH 298".utf8)
        #expect(try Insecure.RSA.verify(signature, for: message, with: key))
        #expect(try Insecure.RSA.verify(signature.dropFirst(), for: message, with: key))
        #expect(try !Insecure.RSA.verify(signature.dropFirst(2), for: message, with: key))
        #expect(try !Insecure.RSA.verify(Data([0]) + signature, for: message, with: key))
        #expect(try !Insecure.RSA.verify(Data(), for: message, with: key))
    }
}
