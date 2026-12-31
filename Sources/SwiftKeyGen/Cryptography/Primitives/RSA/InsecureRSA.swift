import Foundation
import BigInt
import Crypto
import Dispatch
import Synchronization

/// The operations used by SSH. The caller validates generation sizes and
/// normalizes SSH signatures before handing them to either implementation.
protocol RSABackend {
    static func generatePrivateKey(bitSize: Int) throws -> Insecure.RSA.PrivateKey
    static func sign(
        _ message: Data, with privateKey: Insecure.RSA.PrivateKey, hashAlgorithm: Insecure.RSA.HashAlgorithm
    ) throws -> Data
    static func verify(
        _ signature: Data, for message: Data, with publicKey: Insecure.RSA.PublicKey,
        hashAlgorithm: Insecure.RSA.HashAlgorithm
    ) -> Bool
}

extension Insecure {
    /// RSA key components and operations for SSH interoperability.
    ///
    /// Apple platforms use Security.framework for generation, signing, and
    /// verification of 512–8192-bit keys. The SSH generator requires at least
    /// 1024 bits. Larger keys and platforms without Security use Swift.
    ///
    /// - Warning: Private components are accessible in memory. The experimental
    ///   Swift implementation uses variable-time BigInt operations. It blinds
    ///   signatures and decryption and checks the result with the public key.
    ///   Raw operations bypass these protections.
    public enum RSA {
        static let maximumKeySize = 16_384

        /// Select once, before the operation. A native error or invalid signature
        /// must never cause a second attempt with a different implementation.
        static func backend(for bitSize: Int) -> any RSABackend.Type {
            #if canImport(Security)
            if AppleRSA.supportedBitSizes.contains(bitSize) { return AppleRSA.self }
            #endif
            return Portable.self
        }
        
        // MARK: - Key Generation
        
        /// Generates a new RSA key pair.
        ///
        /// Uses public exponent 65537. Errors from Security.framework propagate
        /// without retrying generation in Swift.
        ///
        /// - Parameter bitSize: Desired modulus size in bits (512–16384, multiple of 8). Defaults to 2048.
        /// - Returns: A tuple containing the newly created `PrivateKey` and matching `PublicKey`.
        /// - Throws: `SSHKeyError.invalidKeySize` when the supplied size is unsupported, or
        ///   `SSHKeyError.generationFailed` if a valid key could not be produced.
        /// - Important: This function is for testing / compatibility only and does not attempt to
        ///   enforce modern minimum sizes or policies. Callers are responsible for validating strength.
        public static func generateKeyPair(bitSize: Int = 2048) throws -> (privateKey: PrivateKey, publicKey: PublicKey) {
            guard bitSize >= 512 && bitSize % 8 == 0 else {
                throw SSHKeyError.invalidKeySize(bitSize, "RSA key size must be at least 512 bits and a multiple of 8")
            }
            guard bitSize <= maximumKeySize else {
                throw SSHKeyError.invalidKeySize(bitSize, "RSA key size must not exceed \(maximumKeySize) bits")
            }
            let privateKey = try backend(for: bitSize).generatePrivateKey(bitSize: bitSize)
            return (privateKey, privateKey.publicKey)
        }
        
        // MARK: - Key Types
        
        /// Public portion of an RSA key pair.
        ///
        /// Encapsulates the modulus `n` and public exponent `e`. Utility accessors are provided
        /// for serialization and size queries.
        public struct PublicKey: Sendable {
            /// The RSA modulus (n).
            public let n: BigUInt  // modulus
            /// The public exponent (e). Commonly 65537.
            public let e: BigUInt  // public exponent

            private let cachedContext: RSAMontgomery.PublicContext?

            /// Raw operations also work on keys normally handled by Security.
            /// Only prepare their Swift arithmetic when explicitly requested.
            fileprivate var context: RSAMontgomery.PublicContext? {
                cachedContext ?? RSAMontgomery.PublicContext(modulus: n, exponent: e)
            }
            
            /// Creates a new public key from raw big integer components.
            /// - Parameters:
            ///   - n: The modulus.
            ///   - e: The public exponent.
            public init(n: BigUInt, e: BigUInt) {
                self.n = n
                self.e = e
                self.cachedContext = RSA.backend(for: n.bitWidth) == Portable.self
                    ? RSAMontgomery.PublicContext(modulus: n, exponent: e) : nil
            }
            
            /// Initializes a public key from serialized big‑endian data blobs.
            ///
            /// - Parameters:
            ///   - modulus: Big‑endian representation of the modulus.
            ///   - exponent: Big‑endian representation of the exponent.
            /// - Throws: Never directly, but kept `throws` to align with potential future validation additions.
            public init(modulus: Data, exponent: Data) throws {
                self.init(n: BigUInt(modulus), e: BigUInt(exponent))
            }
            
            /// The modulus serialized as big‑endian bytes.
            public var modulusData: Data {
                return n.serialize()
            }
            
            /// The public exponent serialized as big‑endian bytes.
            public var exponentData: Data {
                return e.serialize()
            }
            
            /// Effective RSA modulus size in bits.
            public var bitSize: Int {
                return n.bitWidth
            }
        }
        
        /// Private portion of an RSA key pair including CRT optimization values.
        ///
        /// All key constituents (`p`, `q`, `d`, CRT pre‑computations) are exposed for
        /// interoperability and testing. Treat these values as sensitive material.
        public struct PrivateKey: Sendable {
            /// The corresponding public key, including its reusable public parameters.
            public let publicKey: PublicKey
            /// Modulus shared with the public key.
            public var n: BigUInt { publicKey.n }
            /// Public exponent.
            public var e: BigUInt { publicKey.e }
            /// Private exponent (d).
            public let d: BigUInt   // private exponent
            /// First prime factor (p).
            public let p: BigUInt   // prime p
            /// Second prime factor (q).
            public let q: BigUInt   // prime q
            
            // Chinese Remainder Theorem optimization values
            /// d (mod p−1)
            public let dP: BigUInt  // d mod (p-1)
            /// d (mod q−1)
            public let dQ: BigUInt  // d mod (q-1)
            /// Multiplicative inverse of q modulo p.
            public let qInv: BigUInt // q^(-1) mod p
            
            /// Creates a private key and derives CRT parameters automatically.
            /// - Parameters:
            ///   - n: Modulus.
            ///   - e: Public exponent.
            ///   - d: Private exponent.
            ///   - p: First prime.
            ///   - q: Second prime.
            public init(n: BigUInt, e: BigUInt, d: BigUInt, p: BigUInt, q: BigUInt) {
                self.init(
                    n: n, e: e, d: d, p: p, q: q,
                    dP: d % (p - 1), dQ: d % (q - 1), qInv: q.inverse(p) ?? 0
                )
            }
            
            /// Creates a private key with pre‑computed CRT fields (used when importing existing keys).
            /// - Parameters:
            ///   - n: Modulus.
            ///   - e: Public exponent.
            ///   - d: Private exponent.
            ///   - p: First prime.
            ///   - q: Second prime.
            ///   - dP: d (mod p−1).
            ///   - dQ: d (mod q−1).
            ///   - qInv: q⁻¹ (mod p).
            public init(n: BigUInt, e: BigUInt, d: BigUInt, p: BigUInt, q: BigUInt, dP: BigUInt, dQ: BigUInt, qInv: BigUInt) {
                self.publicKey = PublicKey(n: n, e: e)
                self.d = d
                self.p = p
                self.q = q
                self.dP = dP
                self.dQ = dQ
                self.qInv = qInv
            }

            /// Both DER INTEGER and SSH mpint encode a positive RSA component
            /// with exactly one sign byte when its high bit is set.
            static func decodeComponent(_ encoded: consuming Data) throws -> BigUInt {
                var bytes = encoded
                defer { bytes.resetBytes(in: bytes.indices) }
                guard let first = bytes.first, first < 0x80,
                      first != 0 || (bytes.dropFirst().first ?? 0) >= 0x80,
                      bytes.count <= RSA.maximumKeySize / 8 + (first == 0 ? 1 : 0) else {
                    throw SSHKeyError.invalidKeyData
                }
                return BigUInt(bytes)
            }

            /// Check the two-prime relationships from RFC 8017 §3.2 before
            /// accepting imported components. Primality testing belongs to generation.
            init(
                validatingModulus n: BigUInt, publicExponent e: BigUInt, privateExponent d: BigUInt,
                p: BigUInt, q: BigUInt, coefficient qInv: BigUInt
            ) throws {
                guard p > 2, q > 2, p != q, p[bitAt: 0], q[bitAt: 0],
                      e > 1, e < n, e[bitAt: 0], d > 0, d < n,
                      qInv > 0, qInv < p, p * q == n, (q * qInv) % p == 1 else {
                    throw SSHKeyError.invalidKeyData
                }
                let dP = d % (p - 1)
                let dQ = d % (q - 1)
                guard (e * dP) % (p - 1) == 1, (e * dQ) % (q - 1) == 1 else {
                    throw SSHKeyError.invalidKeyData
                }
                self.init(n: n, e: e, d: d, p: p, q: q, dP: dP, dQ: dQ, qInv: qInv)
            }
            
            /// Effective RSA modulus size in bits.
            public var bitSize: Int {
                return n.bitWidth
            }
        }
        
        // MARK: - Encryption/Decryption
        
        /// Encrypts data using PKCS#1 v1.5 padding and the supplied public key.
        ///
        /// - Note: PKCS#1 v1.5 padding is susceptible to padding oracle attacks when
        ///   decryption errors are distinguishable. Use OAEP in production contexts.
        /// - Parameters:
        ///   - plaintext: Message bytes to encrypt.
        ///   - publicKey: Target RSA public key.
        /// - Returns: Ciphertext of size equal to the key modulus length in bytes.
        /// - Throws: `SSHKeyError.invalidKeyData` if the message is too large for the modulus minus padding overhead.
        public static func encrypt(_ plaintext: Data, with publicKey: PublicKey) throws -> Data {
            let keyByteSize = (publicKey.bitSize + 7) / 8
            
            // PKCS#1 v1.5 padding limits message size
            guard plaintext.count <= keyByteSize - 11 else {
                throw SSHKeyError.invalidKeyData
            }
            
            // Apply PKCS#1 v1.5 padding
            let paddedMessage = try pkcs1v15Pad(plaintext, keyByteSize: keyByteSize, forEncryption: true)
            
            // Convert to BigUInt and encrypt: c = m^e mod n
            let m = BigUInt(paddedMessage)
            let c = rawEncrypt(m, with: publicKey)
            
            // Convert back to Data with proper size
            return c.serialize().leftPadded(to: keyByteSize)
        }
        
        /// Decrypts data that was produced by `encrypt(_:with:)` (PKCS#1 v1.5).
        ///
        /// - Parameters:
        ///   - ciphertext: Ciphertext bytes whose length must match the key size in bytes.
        ///   - privateKey: The matching RSA private key.
        /// - Returns: The original plaintext message after padding removal.
        /// - Throws: `SSHKeyError.invalidKeyData` if input size is invalid or padding checks fail.
        /// - Warning: Timing differences during padding validation are not masked.
        public static func decrypt(_ ciphertext: Data, with privateKey: PrivateKey) throws -> Data {
            let keyByteSize = (privateKey.bitSize + 7) / 8
            
            guard ciphertext.count == keyByteSize else {
                throw SSHKeyError.invalidKeyData
            }
            
            // Convert to BigUInt
            let c = BigUInt(ciphertext)
            
            // Decrypt using CRT optimization: m = c^d mod n
            let m = try privateOperation(c, with: privateKey)
            
            // Convert to Data and remove padding
            let paddedMessage = m.serialize().leftPadded(to: keyByteSize)
            return try unpadCiphertext(paddedMessage)
        }
        
        // MARK: - Signing/Verification
        
        /// Produces a PKCS#1 v1.5 signature over `message` using the specified hash algorithm.
        ///
        /// The DigestInfo wrapper (hash OID + digest) is padded per PKCS#1 v1.5 and then exponentiated.
        ///
        /// - Parameters:
        ///   - message: Data to be signed.
        ///   - privateKey: RSA private key.
        ///   - hashAlgorithm: Hash function (default `.sha256`).
        /// - Returns: Raw signature bytes whose length equals the key modulus length in bytes.
        /// - Throws: `SSHKeyError.invalidKeyData` if encoding or the private operation fails.
        public static func sign(_ message: Data, with privateKey: PrivateKey, hashAlgorithm: HashAlgorithm = .sha256) throws -> Data {
            try backend(for: privateKey.bitSize).sign(message, with: privateKey, hashAlgorithm: hashAlgorithm)
        }
        
        /// Convenience overload that signs using SHA‑256.
        ///
        /// - Parameters:
        ///   - message: Data to be signed.
        ///   - privateKey: RSA private key.
        /// - Returns: PKCS#1 v1.5 signature bytes.
        /// - Throws: See `sign(_:with:hashAlgorithm:)`.
        public static func sign(_ message: Data, with privateKey: PrivateKey) throws -> Data {
            return try sign(message, with: privateKey, hashAlgorithm: .sha256)
        }
        
        /// Verifies a PKCS#1 v1.5 signature for a message with a chosen hash algorithm.
        ///
        /// The signature is left‑padded with zeros if shorter than the key size (mirroring permissive
        /// behaviors in some SSH tooling). DigestInfo parsing is strict with respect to length and OID.
        ///
        /// - Parameters:
        ///   - signature: Raw signature bytes (may be shorter than modulus length; will be left‑padded for processing).
        ///   - message: Original message that was signed.
        ///   - publicKey: RSA public key.
        ///   - hashAlgorithm: Hash algorithm expected (default `.sha256`).
        /// - Returns: `true` if the signature validates; otherwise `false`.
        /// - Throws: Never; validation failures return `false`.
        public static func verify(_ signature: Data, for message: Data, with publicKey: PublicKey, hashAlgorithm: HashAlgorithm = .sha256) throws -> Bool {
            let keyByteSize = (publicKey.bitSize + 7) / 8
            
            // OpenSSH permits omission of leading zero bytes. SecKey requires
            // the full modulus width, so normalize before dispatch.
            guard !signature.isEmpty, signature.count <= keyByteSize,
                  publicKey.n[bitAt: 0], publicKey.e > 1, publicKey.e[bitAt: 0],
                  publicKey.e < publicKey.n else { return false }
            return backend(for: publicKey.bitSize).verify(
                signature.leftPadded(to: keyByteSize), for: message, with: publicKey, hashAlgorithm: hashAlgorithm
            )
        }
        
        /// Convenience overload that verifies a signature assuming SHA‑256 was used.
        ///
        /// - Parameters:
        ///   - signature: Raw signature bytes.
        ///   - message: Original message.
        ///   - publicKey: RSA public key.
        /// - Returns: `true` if valid; otherwise `false`.
        public static func verify(_ signature: Data, for message: Data, with publicKey: PublicKey) throws -> Bool {
            return try verify(signature, for: message, with: publicKey, hashAlgorithm: .sha256)
        }
        
        // MARK: - Raw Operations
        
        /// Performs the raw modular exponentiation for encryption:  c = m^e mod n.
        ///
        /// - Parameters:
        ///   - message: Integer message representative (< n).
        ///   - publicKey: RSA public key.
        /// - Returns: Ciphertext integer.
        /// - Important: No padding is applied. Callers must supply a properly encoded representative.
        public static func rawEncrypt(_ message: BigUInt, with publicKey: PublicKey) -> BigUInt {
            if message < publicKey.n, let context = publicKey.context {
                return context.power(message)
            }
            return message.power(publicKey.e, modulus: publicKey.n)
        }
        
        /// Performs the raw modular exponentiation for decryption using CRT: m = c^d mod n.
        ///
        /// - Parameters:
        ///   - ciphertext: Integer ciphertext (< n).
        ///   - privateKey: RSA private key.
        /// - Returns: Decrypted integer representative.
        /// - Warning: No padding removal or validation is performed.
        public static func rawDecrypt(_ ciphertext: BigUInt, with privateKey: PrivateKey) -> BigUInt {
            applyCRT(ciphertext, with: privateKey, blindingFactor: nil).value
        }
        
        // MARK: - PEM/DER Parsing
        
        /// Extracts the RSA modulus and exponent from a DER encoded SubjectPublicKeyInfo (SPKI) structure.
        ///
        /// Minimal ASN.1 parsing is performed strictly for the expected RSA public key layout.
        ///
        /// - Parameter spkiDERRepresentation: DER bytes of the SPKI wrapper containing an `RSAPublicKey`.
        /// - Returns: Tuple `(modulus, exponent)` as big‑endian data blobs.
        /// - Throws: `SSHKeyError.invalidFormat` for structural violations or `SSHKeyError.invalidKeyData` for length inconsistencies.
        /// - Important: This parser is intentionally narrow and not a full ASN.1 validator.
        public static func extractPublicKeyComponents(from spkiDERRepresentation: Data) throws -> (modulus: Data, exponent: Data) {
            // SPKI structure for RSA:
            // SubjectPublicKeyInfo ::= SEQUENCE {
            //     algorithm AlgorithmIdentifier,
            //     subjectPublicKey BIT STRING
            // }
            // The BIT STRING contains:
            // RSAPublicKey ::= SEQUENCE {
            //     modulus           INTEGER,  -- n
            //     publicExponent    INTEGER   -- e
            // }
            
            var index = 0
            let data = spkiDERRepresentation
            
            // Check outer SEQUENCE tag (SubjectPublicKeyInfo)
            guard index < data.count, data[index] == 0x30 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            // Skip outer SEQUENCE length
            let (_, outerLengthSize) = try parseASN1Length(data: data, startIndex: index)
            index += outerLengthSize
            
            // Skip AlgorithmIdentifier SEQUENCE
            guard index < data.count, data[index] == 0x30 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            let (algIdLength, algIdLengthSize) = try parseASN1Length(data: data, startIndex: index)
            index += algIdLengthSize + algIdLength
            
            // Parse BIT STRING containing the public key
            guard index < data.count, data[index] == 0x03 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            let (_, bitStringLengthSize) = try parseASN1Length(data: data, startIndex: index)
            index += bitStringLengthSize
            
            // Skip the padding byte of BIT STRING
            guard index < data.count, data[index] == 0x00 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            // Now we're at the RSAPublicKey SEQUENCE
            guard index < data.count, data[index] == 0x30 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            // Skip RSAPublicKey SEQUENCE length
            let (_, rsaPubKeyLengthSize) = try parseASN1Length(data: data, startIndex: index)
            index += rsaPubKeyLengthSize
            
            // Parse modulus (INTEGER)
            guard index < data.count, data[index] == 0x02 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            let (modulusLength, modulusLengthSize) = try parseASN1Length(data: data, startIndex: index)
            index += modulusLengthSize
            
            guard index + modulusLength <= data.count else {
                throw SSHKeyError.invalidKeyData
            }
            
            let modulus = data[index..<(index + modulusLength)]
            index += modulusLength
            
            // Parse exponent (INTEGER)
            guard index < data.count, data[index] == 0x02 else {
                throw SSHKeyError.invalidFormat
            }
            index += 1
            
            let (exponentLength, exponentLengthSize) = try parseASN1Length(data: data, startIndex: index)
            index += exponentLengthSize
            
            guard index + exponentLength <= data.count else {
                throw SSHKeyError.invalidKeyData
            }
            
            let exponent = data[index..<(index + exponentLength)]
            
            return (modulus: Data(modulus), exponent: Data(exponent))
        }
        
        /// Parse ASN.1 length field
        private static func parseASN1Length(data: Data, startIndex: Int) throws -> (length: Int, bytesUsed: Int) {
            guard startIndex < data.count else {
                throw SSHKeyError.invalidFormat
            }
            
            let firstByte = data[startIndex]
            
            if firstByte & 0x80 == 0 {
                // Short form: length is in the first byte
                return (length: Int(firstByte), bytesUsed: 1)
            } else {
                // Long form: first byte indicates number of length bytes
                let lengthOfLength = Int(firstByte & 0x7F)
                guard lengthOfLength > 0 && lengthOfLength <= 4 else {
                    throw SSHKeyError.invalidFormat
                }
                
                guard startIndex + 1 + lengthOfLength <= data.count else {
                    throw SSHKeyError.invalidKeyData
                }
                
                var length = 0
                for i in 0..<lengthOfLength {
                    length = (length << 8) | Int(data[startIndex + 1 + i])
                }
                
                return (length: length, bytesUsed: 1 + lengthOfLength)
            }
        }
        
        // MARK: - Portable RSA

        /// The Swift implementation is also exercised directly in interoperability
        /// tests on platforms where the default backend is Security.framework.
        enum Portable: RSABackend {
            static func generatePrivateKey(bitSize: Int) throws -> PrivateKey {
                let e = RSAPrimeGenerator.publicExponent
                let (p, q) = try RSAPrimeGenerator(bitSize: bitSize / 2).generatePair()
                let n = p * q
                let pMinusOne = p - 1
                let qMinusOne = q - 1
                let lambda = (pMinusOne / pMinusOne.greatestCommonDivisor(with: qMinusOne)) * qMinusOne
                guard n.bitWidth == bitSize, let d = e.inverse(lambda), d.bitWidth > bitSize / 2,
                      let coefficient = q.inverse(p) else {
                    throw SSHKeyError.generationFailed("Invalid RSA key components")
                }
                return PrivateKey(
                    n: n, e: e, d: d, p: p, q: q,
                    dP: d % pMinusOne, dQ: d % qMinusOne, qInv: coefficient
                )
            }

            static func sign(
                _ message: Data, with privateKey: PrivateKey, hashAlgorithm: HashAlgorithm
            ) throws -> Data {
                let keyByteSize = (privateKey.bitSize + 7) / 8
                let encoded = try signatureRepresentative(message, algorithm: hashAlgorithm, byteCount: keyByteSize)
                let signature = try privateOperation(encoded, with: privateKey)
                return signature.serialize().leftPadded(to: keyByteSize)
            }

            static func verify(
                _ signature: Data, for message: Data, with publicKey: PublicKey, hashAlgorithm: HashAlgorithm
            ) -> Bool {
                let value = BigUInt(signature)
                guard value < publicKey.n,
                      let expected = try? signatureRepresentative(
                        message, algorithm: hashAlgorithm, byteCount: (publicKey.bitSize + 7) / 8
                      ) else { return false }
                return rawEncrypt(value, with: publicKey) == expected
            }

            /// EMSA-PKCS1-v1_5 encoding shared by signing and strict verification.
            private static func signatureRepresentative(
                _ message: Data, algorithm: HashAlgorithm, byteCount: Int
            ) throws -> BigUInt {
                let hash = switch algorithm {
                case .sha1: message.sha1DataInsecure()
                case .sha256: message.sha256Data()
                case .sha384: message.sha384Data()
                case .sha512: message.sha512Data()
                }
                let block = try pkcs1v15Pad(algorithm.oid + hash, keyByteSize: byteCount, forEncryption: false)
                return BigUInt(block)
            }
        }

        /// Use a fresh random blinding factor for every signature or decryption.
        /// Check the recombined result before exposing it to the caller.
        private static func privateOperation(_ input: BigUInt, with key: PrivateKey) throws -> BigUInt {
            guard key.n > 3, input < key.n, key.p > 1, key.q > 1,
                  key.p[bitAt: 0], key.q[bitAt: 0], key.e > 1, key.e[bitAt: 0] else {
                throw SSHKeyError.invalidKeyData
            }
            let factor = BigUInt.randomInteger(lessThan: key.n - 3) + 2
            let blinded = (input * rawEncrypt(factor, with: key.publicKey)) % key.n
            let operation = applyCRT(blinded, with: key, blindingFactor: factor)
            guard let inverse = operation.inverse else { throw SSHKeyError.invalidKeyData }
            let result = (operation.value * inverse) % key.n
            guard rawEncrypt(result, with: key.publicKey) == input else { throw SSHKeyError.invalidKeyData }
            return result
        }

        /// The two exponentiations and the inverse of the blinding factor are
        /// independent. Each worker owns its scratch space and publishes once.
        private static func applyCRT(
            _ input: BigUInt, with key: PrivateKey, blindingFactor: BigUInt?
        ) -> (value: BigUInt, inverse: BigUInt?) {
            let parts = Mutex<(BigUInt, BigUInt, BigUInt?)>((0, 0, nil))
            DispatchQueue.concurrentPerform(iterations: blindingFactor == nil ? 2 : 3) { index in
                switch index {
                case 0:
                    let a = RSAMontgomery.power(input, exponent: key.dP, modulus: key.p)
                    parts.withLock { $0.0 = a }
                case 1:
                    let b = RSAMontgomery.power(input, exponent: key.dQ, modulus: key.q)
                    parts.withLock { $0.1 = b }
                default:
                    let inverse = blindingFactor?.inverse(key.n)
                    parts.withLock { $0.2 = inverse }
                }
            }
            let (a, b, inverse) = parts.withLock { $0 }
            // Imported keys may have p < q, so first reduce b modulo p.
            let difference = a + key.p - (b % key.p)
            let h = (key.qInv * difference) % key.p
            return (b + h * key.q, inverse)
        }
        
        // MARK: - Padding
        
        /// Apply PKCS#1 v1.5 padding
        private static func pkcs1v15Pad(_ message: Data, keyByteSize: Int, forEncryption: Bool) throws -> Data {
            let paddingType: UInt8 = forEncryption ? 0x02 : 0x01
            let minPaddingLength = 8
            
            guard message.count <= keyByteSize - minPaddingLength - 3 else {
                throw SSHKeyError.invalidKeyData
            }
            
            var padded = Data()
            padded.append(0x00)
            padded.append(paddingType)
            
            let paddingLength = keyByteSize - message.count - 3
            
            if forEncryption {
                // Random non-zero padding for encryption
                var padding = try Data.generateSecureRandomBytes(count: paddingLength)
                // Resample zeros so every permitted padding byte is equally likely.
                for index in padding.indices where padding[index] == 0 {
                    padding[index] = UInt8.random(in: 1...255)
                }
                padded.append(padding)
            } else {
                // 0xFF padding for signing
                padded.append(Data(repeating: 0xFF, count: paddingLength))
            }
            
            padded.append(0x00)
            padded.append(message)
            
            return padded
        }
        
        /// Remove PKCS#1 v1.5 padding
        private static func unpadCiphertext(_ padded: Data) throws -> Data {
            guard padded.count >= 11 else {
                throw SSHKeyError.invalidKeyData
            }
            
            guard padded[0] == 0x00 else {
                throw SSHKeyError.invalidKeyData
            }
            
            guard padded[1] == 0x02 else {
                throw SSHKeyError.invalidKeyData
            }
            
            // Find the 0x00 separator
            var separatorIndex = -1
            for i in 2..<padded.count {
                if padded[i] == 0x00 {
                    separatorIndex = i
                    break
                }
            }
            
            guard separatorIndex >= 10 else {
                throw SSHKeyError.invalidKeyData
            }
            
            return padded[(separatorIndex + 1)...]
        }
        
        // MARK: - DigestInfo
        
        public enum HashAlgorithm {
            case sha1
            case sha256
            case sha384
            case sha512
            
            var oid: Data {
                switch self {
                case .sha1:
                    return Data([0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14])
                case .sha256:
                    return Data([0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20])
                case .sha384:
                    return Data([0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30])
                case .sha512:
                    return Data([0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40])
                }
            }
        }
    }
}
