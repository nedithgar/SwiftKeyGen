import BigInt
import Crypto

/// RSA exponentiation modulo an odd integer. BigUInt owns the key components,
/// conversions and reductions at the boundary. Each intermediate residue here
/// has exactly as many machine words as the modulus.
enum RSAMontgomery {
    /// Only public values are cached. Precomputing R² mod n avoids a division
    /// on each verification and both public operations used during signing.
    struct PublicContext: Sendable {
        private let words: [UInt]
        private let square: [UInt]
        private let factor: UInt

        init?(modulus: BigUInt, exponent: BigUInt) {
            guard exponent == 65537, modulus > 1, modulus[bitAt: 0],
                  modulus.bitWidth <= Insecure.RSA.maximumKeySize else { return nil }
            words = Array(modulus.words)
            factor = reductionFactor(words[0])
            let squaredRadix = (BigUInt(1) << (2 * words.count * UInt.bitWidth)) % modulus
            square = paddedWords(squaredRadix, count: words.count)
        }

        /// The caller has checked that the representative is less than n.
        func power(_ base: BigUInt) -> BigUInt {
            let count = words.count
            var input = paddedWords(base, count: count)
            var a = [UInt](repeating: 0, count: count)
            var b = [UInt](repeating: 0, count: count)
            defer {
                clear(&input)
                clear(&a)
                clear(&b)
            }
            let n = words.span
            multiply(input.span, square.span, modulus: n, factor: factor, into: &a)
            // 65537 = 2^16 + 1. The final multiply by the original input
            // simultaneously converts the answer out of Montgomery form.
            for _ in 0..<8 {
                multiply(a.span, a.span, modulus: n, factor: factor, into: &b)
                multiply(b.span, b.span, modulus: n, factor: factor, into: &a)
            }
            multiply(a.span, input.span, modulus: n, factor: factor, into: &b)
            return BigUInt(words: b)
        }
    }

    private static func paddedWords(_ number: BigUInt, count: Int) -> [UInt] {
        var result = [UInt](repeating: 0, count: count)
        for (i, word) in number.words.enumerated() { result[i] = word }
        return result
    }

    /// Compute -n⁻¹ modulo the word radix. Each Newton step doubles the
    /// number of valid inverse bits, starting with one bit for odd n.
    private static func reductionFactor(_ lowWord: UInt) -> UInt {
        var inverse = UInt(1)
        for _ in 0..<UInt.bitWidth.trailingZeroBitCount {
            inverse &*= 2 &- lowWord &* inverse
        }
        return 0 &- inverse
    }

    static func power(_ base: BigUInt, exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        guard modulus > 1, modulus[bitAt: 0] else {
            return base.power(exponent, modulus: modulus)
        }

        var words = Array(modulus.words)
        let count = words.count
        let width = count * UInt.bitWidth
        let factor = reductionFactor(words[0])
        // R is one word wider than the largest residue. Enter Montgomery
        // form by multiplying both 1 and the base by R modulo n.
        var a = paddedWords((BigUInt(1) << width) % modulus, count: count)
        var b = [UInt](repeating: 0, count: count)
        var multiplier = paddedWords((base << width) % modulus, count: count)
        var table = [UInt](repeating: 0, count: 16 * count)
        defer {
            clear(&words)
            clear(&a)
            clear(&b)
            clear(&multiplier)
            clear(&table)
        }
        let n = words.span
        for i in 0..<count {
            table[i] = a[i]
            table[count + i] = multiplier[i]
        }
        for row in 2..<16 {
            let previous = (row - 1) * count ..< row * count
            multiply(table.span.extracting(previous), multiplier.span, modulus: n, factor: factor, into: &b)
            for i in 0..<count { table[row * count + i] = b[i] }
        }

        // Use a fixed four-bit window, including leading zero windows.
        let digits = exponent.words
        for i in (0..<max(count, digits.count)).reversed() {
            let word = i < digits.count ? digits[i] : 0
            for shift in stride(from: UInt.bitWidth - 4, through: 0, by: -4) {
                selectPower((word >> shift) & 15, from: table.span, into: &multiplier)
                for _ in 0..<2 {
                    multiply(a.span, a.span, modulus: n, factor: factor, into: &b)
                    multiply(b.span, b.span, modulus: n, factor: factor, into: &a)
                }
                multiply(a.span, multiplier.span, modulus: n, factor: factor, into: &b)
                swap(&a, &b)
            }
        }
        // A multiply by ordinary 1 removes the remaining factor of R.
        clear(&multiplier)
        multiplier[0] = 1
        multiply(a.span, multiplier.span, modulus: n, factor: factor, into: &b)
        return BigUInt(words: b)
    }

    /// Scan all rows so an exponent digit doesn't select a memory address.
    private static func selectPower(_ digit: UInt, from table: Span<UInt>, into words: inout [UInt]) {
        var output = words.mutableSpan
        output.update(repeating: 0)
        let count = output.count
        for row in 0..<16 {
            // Only a zero XOR underflows and sets the top bit.
            let match = ((UInt(row) ^ digit) &- 1) >> (UInt.bitWidth - 1)
            let mask = 0 &- match
            var i = 0
            while i < count {
                output[i] |= table[row * count + i] & mask
                i += 1
            }
        }
    }

    private static func clear(_ words: inout [UInt]) {
        var buffer = words.mutableSpan
        buffer.update(repeating: 0)
    }

    /// Integrated operand scanning (Koç, Acar & Kaliski, 1996).
    /// Add one column of x*y and a multiple of n that cancels its low
    /// word. Keep their carries separate so each sum fits in two words.
    private static func multiply(
        _ x: Span<UInt>, _ y: Span<UInt>, modulus: Span<UInt>, factor: UInt,
        into result: inout [UInt]
    ) {
        var t = result.mutableSpan
        let count = modulus.count
        precondition(count > 0 && t.count == count && x.count == count && y.count == count)
        t.update(repeating: 0)
        var top: UInt = 0
        var i = 0
        while i < count {
            let digit = y[i]
            let first = x[0].multipliedFullWidth(by: digit)
            let low = first.low &+ t[0]
            let multiple = low &* factor
            let reducedFirst = modulus[0].multipliedFullWidth(by: multiple)
            var productCarry = first.high &+ (low < first.low ? 1 : 0)
            // The first low words sum to zero modulo the word radix.
            var reductionCarry = reducedFirst.high &+ ((low | (0 &- low)) >> (UInt.bitWidth - 1))
            var j = 1
            while j < count {
                let product = x[j].multipliedFullWidth(by: digit)
                let partial = product.low &+ t[j]
                let sum = partial &+ productCarry
                productCarry = product.high &+ (partial < product.low ? 1 : 0) &+ (sum < partial ? 1 : 0)

                let reduction = modulus[j].multipliedFullWidth(by: multiple)
                let subtotal = reduction.low &+ reductionCarry
                let reduced = subtotal &+ sum
                reductionCarry = reduction.high &+ (subtotal < reduction.low ? 1 : 0) &+ (reduced < subtotal ? 1 : 0)
                t[j - 1] = reduced
                j += 1
            }
            let subtotal = productCarry &+ reductionCarry
            let last = subtotal &+ top
            t[count - 1] = last
            top = (subtotal < productCarry ? 1 : 0) | (last < subtotal ? 1 : 0)
            i += 1
        }

        // The result is less than 2n. Subtract n, restoring it on underflow.
        var borrow: UInt = 0
        var j = 0
        while j < count {
            let word = t[j]
            let diff = word &- modulus[j]
            t[j] = diff &- borrow
            borrow = (diff > word ? 1 : 0) | (diff < borrow ? 1 : 0)
            j += 1
        }
        let mask = top &- borrow
        var carry: UInt = 0
        j = 0
        while j < count {
            let word = t[j]
            let sum = word &+ (modulus[j] & mask)
            let restored = sum &+ carry
            t[j] = restored
            carry = (sum < word ? 1 : 0) | (restored < sum ? 1 : 0)
            j += 1
        }
    }
}
