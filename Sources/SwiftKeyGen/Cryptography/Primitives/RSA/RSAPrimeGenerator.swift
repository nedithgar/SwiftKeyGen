import BigInt
import Dispatch
import Foundation
import Synchronization

/// The two independent prime searches used for a two-prime RSA key.
struct RSAPrimeGenerator: Sendable {
    static let publicExponent: BigUInt = 65537

    private let bitSize: Int
    private let lowerBound: BigUInt

    init(bitSize: Int) {
        self.bitSize = bitSize
        // A pair above sqrt(2^(2k-1)) always produces a 2k-bit modulus.
        lowerBound = (BigUInt(1) << (2 * bitSize - 1)).squareRoot()
    }

    func generatePair() throws -> (p: BigUInt, q: BigUInt) {
        // The public API is synchronous. Run at most two searches, join both
        // before returning and never hold the lock during a search.
        let maximumAttempts = max(25_000, 10 * bitSize)
        let results = Mutex<[Result<BigUInt, any Error>]>([])
        DispatchQueue.concurrentPerform(iterations: 2) { _ in
            let result = Result { try generatePrime(maximumAttempts: maximumAttempts) }
            results.withLock { $0.append(result) }
        }
        let (a, b) = try results.withLock { (try $0[0].get(), try $0[1].get()) }
        let (p, q) = a > b ? (a, b) : (b, a)
        guard p - q > BigUInt(1) << (bitSize - 100) else {
            throw SSHKeyError.generationFailed("RSA prime separation check failed")
        }
        return (p, q)
    }

    private var rounds: Int {
        // Keep at least BoringSSL's BN_prime_checks_for_size count for random
        // candidates, including the small legacy sizes used by the raw API.
        switch bitSize {
        case ..<308: 27
        case ..<512: 10
        case ..<1024: 8
        case ..<2048: 7
        default: 6
        }
    }

    func generatePrime(maximumAttempts: Int) throws -> BigUInt {
        // Byte-aligned RSA moduli can have non-byte-aligned factors (e.g. 1032 bits).
        let byteCount = (bitSize + 7) / 8
        let excess = 8 * byteCount - bitSize
        for _ in 0..<maximumAttempts {
            var bytes = try Data.generateSecureRandomBytes(count: byteCount)
            defer { bytes.resetBytes(in: bytes.indices) }
            bytes[0] &= 0xff >> excess
            bytes[0] |= 0x80 >> excess
            bytes[byteCount - 1] |= 1
            let candidate = BigUInt(bytes)
            guard candidate > lowerBound, Self.passesSieve(bytes.span),
                  candidate % Self.publicExponent != 1 else { continue }
            if Self.isProbablePrime(candidate, rounds: rounds) { return candidate }
        }
        throw SSHKeyError.generationFailed("RSA prime search exhausted its random candidates")
    }

    // Group odd primes into 32-bit products. One pass over the candidate
    // tests multiple primes without allocating any BigUInt remainders.
    private static let sieveProducts: [UInt64] = {
        var composite = InlineArray<8192, Bool>(repeating: false)
        var products = [UInt64]()
        var product: UInt64 = 1
        for p in stride(from: 3, to: composite.count, by: 2) where !composite[p] {
            for multiple in stride(from: p * p, to: composite.count, by: 2 * p) {
                composite[multiple] = true
            }
            if product * UInt64(p) > UInt32.max {
                products.append(product)
                product = 1
            }
            product *= UInt64(p)
        }
        products.append(product)
        return products
    }()

    /// Only called for odd prime candidates larger than all sieve factors.
    static func passesSieve(_ bytes: Span<UInt8>) -> Bool {
        let prefixCount = bytes.count % 4
        var prefix: UInt64 = 0
        for i in 0..<prefixCount { prefix = (prefix << 8) | UInt64(bytes[i]) }
        for product in sieveProducts {
            var remainder = prefix
            var i = prefixCount
            while i < bytes.count {
                let word = UInt64(bytes.readUInt32BigEndian(at: i))
                remainder = ((remainder << 32) | word) % product
                i += 4
            }
            var divisor = product
            while remainder != 0 {
                (divisor, remainder) = (remainder, divisor % remainder)
            }
            if divisor != 1 { return false }
        }
        return true
    }

    /// Miller–Rabin with independent, uniformly sampled bases in 2...n-2.
    static func isProbablePrime(_ n: BigUInt, rounds: Int) -> Bool {
        precondition(rounds > 0)
        guard n > 3 else { return n == 2 || n == 3 }
        guard n[bitAt: 0] else { return false }
        let minusOne = n - 1
        let shifts = minusOne.trailingZeroBitCount
        let exponent = minusOne >> shifts
        let limit = n - 3
        witnesses: for _ in 0..<rounds {
            let base = BigUInt.randomInteger(lessThan: limit) + 2
            var x = RSAMontgomery.power(base, exponent: exponent, modulus: n)
            if x == 1 || x == minusOne { continue }
            for _ in 1..<shifts {
                x = (x * x) % n
                if x == minusOne { continue witnesses }
                if x == 1 { return false }
            }
            return false
        }
        return true
    }
}
