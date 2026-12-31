#if canImport(Security)
import Crypto
import Foundation
import Testing
@testable import SwiftKeyGen

/// Run alone in Release with SWIFTKEYGEN_RSA_SAMPLES set to a positive count.
/// No absolute timing thresholds: hardware, load and prime searches vary.
@Suite("RSA performance comparison", .tags(.performance, .integration, .rsa, .slow))
struct RSAPerformanceIntegrationTests {
    private static let samples = Int(ProcessInfo.processInfo.environment["SWIFTKEYGEN_RSA_SAMPLES"] ?? "") ?? 0
    private let message = Data("SwiftKeyGen RSA interoperability".utf8)

    @Test("Compare pure Swift RSA and Apple Security", .enabled(if: samples > 0))
    func compareWithSecurity() throws {
        print("backend,bits,sample,generation_ms,signing_ms,verification_ms")
        // Exclude a warm-up for each size and alternate order to spread scheduling noise.
        for sample in 0...Self.samples {
            for bits in [2048, 3072, 4096] {
                if sample.isMultiple(of: 2) {
                    try measure(Insecure.RSA.Portable.self, bits: bits, sample: sample)
                    try measure(AppleRSA.self, bits: bits, sample: sample)
                } else {
                    try measure(AppleRSA.self, bits: bits, sample: sample)
                    try measure(Insecure.RSA.Portable.self, bits: bits, sample: sample)
                }
            }
        }
    }

    private func measure(_ backend: any RSABackend.Type, bits: Int, sample: Int) throws {
        let (key, generation) = try timed { try backend.generatePrivateKey(bitSize: bits) }
        try #require(key.bitSize == bits)
        let (signature, signing) = try timed { try backend.sign(message, with: key, hashAlgorithm: .sha256) }
        let (valid, verification) = timed {
            backend.verify(signature, for: message, with: key.publicKey, hashAlgorithm: .sha256)
        }
        try #require(valid)
        let name = backend == AppleRSA.self ? "Security" : "Swift"
        if sample > 0 { print("\(name),\(bits),\(sample),\(generation),\(signing),\(verification)") }
    }

    private func timed<T>(_ operation: () throws -> T) rethrows -> (T, Double) {
        let clock = ContinuousClock()
        let start = clock.now
        let value = try operation()
        return (value, start.duration(to: clock.now) / .milliseconds(1))
    }
}
#endif
