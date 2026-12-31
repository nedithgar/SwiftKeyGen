import BigInt
import Crypto
import Foundation
import Testing
@testable import SwiftKeyGen

@Suite("RSA prime generation", .tags(.unit, .rsa))
struct RSAPrimeGeneratorUnitTests {
    @Test("Exhaustion fails without a deterministic fallback")
    func exhaustedSearch() {
        let generator = RSAPrimeGenerator(bitSize: 512)
        #expect(throws: SSHKeyError.generationFailed("RSA prime search exhausted its random candidates")) {
            try generator.generatePrime(maximumAttempts: 0)
        }
    }

    @Test("Reject sizes above the OpenSSH modulus limit before generation")
    func oversizedModulus() {
        #expect(throws: SSHKeyError.self) {
            try Insecure.RSA.generateKeyPair(bitSize: 16_392)
        }
    }

    @Test("Grouped trial division checks all bytes", arguments: [31, 32, 33, 34])
    func smallPrimeSieve(byteCount: Int) {
        let high = BigUInt(1) << (byteCount * 8 - 1)
        // Construct numbers with a known small factor, including the last
        // prime below the sieve bound.
        for factor: BigUInt in [3, 5, 257, 997, 8191] {
            let multiple = ((high / factor) | 1) * factor
            let bytes = multiple.serialize()
            #expect(bytes.count == byteCount)
            let passed = RSAPrimeGenerator.passesSieve(bytes.span)
            #expect(!passed)
        }
        let prime = ((BigUInt(1) << 127) - 1).serialize()
        let passed = RSAPrimeGenerator.passesSieve(prime.span)
        #expect(passed)
    }

    @Test("Primality test handles edge cases and powers of two in p-1")
    func primality() {
        for n: BigUInt in [0, 1, 4, 256] {
            #expect(!RSAPrimeGenerator.isProbablePrime(n, rounds: 8))
        }
        for p: BigUInt in [2, 3, 5, 65537, (BigUInt(1) << 127) - 1] {
            #expect(RSAPrimeGenerator.isProbablePrime(p, rounds: 8))
        }
    }

    @Test("Exact-width factors and CRT parameters", arguments: [512, 1024, 1032, 1536])
    func keyComponents(bits: Int) throws {
        let key = try Insecure.RSA.Portable.generatePrivateKey(bitSize: bits)
        let publicKey = key.publicKey
        #expect(publicKey.bitSize == bits)
        #expect(publicKey.n == key.p * key.q)
        #expect(publicKey.e == 65537)
        #expect(key.p.bitWidth == bits / 2)
        #expect(key.q.bitWidth == bits / 2)
        #expect(key.p > key.q + (BigUInt(1) << (bits / 2 - 100)))
        #expect((key.dP * key.e) % (key.p - 1) == 1)
        #expect((key.dQ * key.e) % (key.q - 1) == 1)
        #expect((key.qInv * key.q) % key.p == 1)
    }

    @Test("A shared key can sign concurrently with independent blinding factors")
    func concurrentSignatures() async throws {
        let key = try Insecure.RSA.Portable.generatePrivateKey(bitSize: 1024)
        let message = Data("RSA signing".utf8)
        let signature = try Insecure.RSA.Portable.sign(message, with: key, hashAlgorithm: .sha256)
        #expect(Insecure.RSA.Portable.verify(signature, for: message, with: key.publicKey, hashAlgorithm: .sha256))
        try await withThrowingTaskGroup(of: Data.self) { group in
            for _ in 0..<4 {
                group.addTask { try Insecure.RSA.Portable.sign(message, with: key, hashAlgorithm: .sha256) }
            }
            for try await result in group {
                #expect(result == signature)
            }
        }
    }

    @Test("An invalid CRT result is never returned to the caller")
    func checkedSignatures() throws {
        let (key, _) = try Insecure.RSA.generateKeyPair(bitSize: 1024)
        let message = Data("RSA signing".utf8)
        let invalidKey = Insecure.RSA.PrivateKey(
            n: key.n, e: key.e, d: key.d, p: key.p, q: key.q, dP: 0, dQ: 0, qInv: key.qInv
        )
        #expect(throws: SSHKeyError.invalidKeyData) {
            try Insecure.RSA.Portable.sign(message, with: invalidKey, hashAlgorithm: .sha256)
        }
    }
}
