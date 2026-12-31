import Testing
@testable import SwiftKeyGen
import Foundation

@Suite("BCrypt PBKDF Unit Tests", .tags(.unit))
struct BCryptUnitTests {
    // MARK: Shared Fixtures
    private enum Fixture {
        static let defaultPassword = "password"
        static let altPassword1 = "password1"
        static let altPassword2 = "password2"
        static let unicodePassword = "пароль🔐" // Russian + emoji
        static let eightByteSalt = Data("saltsalt".utf8) // 8 bytes as used commonly in vectors
        static let smallSaltA = Data([0x01, 0x02, 0x03, 0x04])
        static let smallSaltB = Data([0x05, 0x06, 0x07, 0x08])
        static let fullSaltSeq = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        static let distributionSalt = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
    }

    // MARK: Helper
    @discardableResult
    private static func derive(
        password: String,
        salt: Data,
        length: Int,
        rounds: Int
    ) throws -> Data {
        try BCryptPBKDF.deriveKey(
            password: password,
            salt: salt,
            outputByteCount: length,
            rounds: rounds
        )
    }

    // MARK: - Valid Derivation Scenarios
    @Suite("Valid Derivations")
    struct ValidDerivationTests {
        @Test("Derives key with standard parameters")
        func derivesKeyWithStandardInputs() throws {
            let length = 32
            let key = try derive(
                password: Fixture.defaultPassword,
                salt: Fixture.fullSaltSeq,
                length: length,
                rounds: 16
            )
            #expect(key.count == length)
            #expect(!key.allSatisfy { $0 == 0 })
        }

        @Test("Deterministic derivation for identical inputs")
        func deterministicOutput() throws {
            let length = 64
            let rounds = 4
            let key1 = try derive(password: "test123", salt: Fixture.fullSaltSeq, length: length, rounds: rounds)
            let key2 = try derive(password: "test123", salt: Fixture.fullSaltSeq, length: length, rounds: rounds)
            #expect(key1 == key2)
        }

        @Test("Different passwords yield different keys")
        func differentPasswords() throws {
            let length = 32
            let rounds = 4
            let key1 = try derive(password: Fixture.altPassword1, salt: Fixture.fullSaltSeq, length: length, rounds: rounds)
            let key2 = try derive(password: Fixture.altPassword2, salt: Fixture.fullSaltSeq, length: length, rounds: rounds)
            #expect(key1 != key2)
        }

        @Test("Different salts yield different keys")
        func differentSalts() throws {
            let length = 32
            let rounds = 4
            let key1 = try derive(password: Fixture.defaultPassword, salt: Fixture.smallSaltA, length: length, rounds: rounds)
            let key2 = try derive(password: Fixture.defaultPassword, salt: Fixture.smallSaltB, length: length, rounds: rounds)
            #expect(key1 != key2)
        }

        @Test("Unicode password supported & deterministic")
        func unicodePasswordDeterministic() throws {
            let length = 48
            let rounds = 4
            let key1 = try derive(password: Fixture.unicodePassword, salt: Fixture.fullSaltSeq, length: length, rounds: rounds)
            let key2 = try derive(password: Fixture.unicodePassword, salt: Fixture.fullSaltSeq, length: length, rounds: rounds)
            #expect(key1.count == length)
            #expect(key1 == key2)
        }

        @Test("Expands to multiple output sizes & non-linear distribution")
        func keyExpansionAndNonLinearDistribution() throws {
            let password = "testpassword"
            let salt = Fixture.eightByteSalt
            let rounds = 4
            let sizes = [16, 32, 48, 64, 96, 128]
            for size in sizes {
                let key = try derive(password: password, salt: salt, length: size, rounds: rounds)
                #expect(key.count == size)
            }
            // Non-linear: shorter output is not a simple prefix of longer output
            let key64 = try derive(password: password, salt: salt, length: 64, rounds: rounds)
            let key32 = try derive(password: password, salt: salt, length: 32, rounds: rounds)
            #expect(Data(key64.prefix(32)) != key32)
        }
    }

    // MARK: - Parameter Validation
    @Suite("Parameter Validation")
    struct ParameterValidationTests {
        @Test("Empty password rejected")
        func emptyPasswordFails() throws {
            #expect(throws: SSHKeyError.self) {
                _ = try derive(password: "", salt: Data([0x00, 0x01, 0x02, 0x03]), length: 32, rounds: 16)
            }
        }

        @Test("Empty salt rejected")
        func emptySaltFails() throws {
            #expect(throws: SSHKeyError.self) {
                _ = try derive(password: Fixture.defaultPassword, salt: Data(), length: 32, rounds: 16)
            }
        }

        @Test("Rounds must be positive")
        func invalidRoundsFails() throws {
            #expect(throws: SSHKeyError.self) {
                _ = try derive(password: Fixture.defaultPassword, salt: Fixture.smallSaltA, length: 32, rounds: 0)
            }
        }
    }

    // MARK: - Cancellation
    @Test("Cancellation interrupts an in-progress bcrypt hash")
    func cancellationInterruptsBcryptHash() {
        var checkpointCount = 0

        #expect(throws: CancellationError.self) {
            _ = try BCryptPBKDF.deriveKey(
                password: Fixture.defaultPassword,
                salt: Fixture.eightByteSalt,
                outputByteCount: 32,
                rounds: 1
            ) {
                checkpointCount += 1
                if checkpointCount == 10 {
                    throw CancellationError()
                }
            }
        }

        #expect(checkpointCount == 10)
    }

    @Test("Derivation observes cancellation from its enclosing Swift task")
    func observesEnclosingTaskCancellation() async {
        let task = Task {
            withUnsafeCurrentTask { currentTask in
                currentTask?.cancel()
            }

            return try BCryptPBKDF.deriveKey(
                password: Fixture.defaultPassword,
                salt: Fixture.eightByteSalt,
                outputByteCount: 32,
                rounds: 1
            )
        }

        do {
            _ = try await task.value
            Issue.record("Expected derivation to throw CancellationError")
        } catch is CancellationError {
            // Expected.
        } catch {
            Issue.record("Expected CancellationError, got \(error)")
        }
    }

    // MARK: - Output Characteristics
    @Suite("Output Characteristics")
    struct OutputCharacteristicsTests {
        @Test("Non-linear output distribution has entropy")
        func nonLinearOutputEntropy() throws {
            let key = try derive(
                password: "testpassword",
                salt: Fixture.distributionSalt,
                length: 96,
                rounds: 8
            )
            let uniqueCount = Set(key).count
            #expect(uniqueCount > 16)
        }

        // OpenBSD regress/lib/libutil/bcrypt_pbkdf/bcrypt_pbkdf_test.c
        // The 64-byte case also checks interleaving across two bcrypt blocks.
        @Test("Matches OpenBSD bcrypt_pbkdf vectors", arguments: [
            (4, "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9"),
            (8, "e1367ec5151a33faac4cc1c144cd23fa15d5548493ecc99b9b5d9c0d3b27bec7"
                + "6227ea66088b849b20ab7aa478010246e74bba51723fefa9f9474d6508845e8d")
        ])
        func openBSDVectors(rounds: Int, expectedHex: String) throws {
            let expected = try #require(Data(hexString: expectedHex))
            let derived = try derive(
                password: Fixture.defaultPassword,
                salt: Data("salt".utf8),
                length: expected.count,
                rounds: rounds
            )
            #expect(derived == expected)
        }
    }

    // MARK: - Performance
    @Test("Rounds scaling impacts derivation time", .tags(.performance))
    func performanceScaling() throws {
        // Heuristic: higher rounds should cost more time. Not a micro-benchmark.
        let basePassword = "testpassword"
        let salt = Data("12345678".utf8)
        let length = 32

        let t1Start = Date()
        _ = try Self.derive(password: basePassword, salt: salt, length: length, rounds: 1)
        let t1 = Date().timeIntervalSince(t1Start)

        let t2Start = Date()
        _ = try Self.derive(password: basePassword, salt: salt, length: length, rounds: 16)
        let t2 = Date().timeIntervalSince(t2Start)

        // Allow occasional equal time due to timer granularity but expect strictly greater normally.
        #expect(t2 >= t1)
    }
}
