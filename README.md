# SwiftKeyGen

[![CI](https://github.com/nedithgar/SwiftKeyGen/actions/workflows/ci.yml/badge.svg)](https://github.com/nedithgar/SwiftKeyGen/actions/workflows/ci.yml)
[![Swift](https://img.shields.io/badge/Swift-6.2-orange?logo=swift&logoColor=white)](https://www.swift.org)
[![Platforms](https://img.shields.io/badge/platforms-iOS%20%7C%20macOS%20%7C%20tvOS%20%7C%20watchOS%20%7C%20macCatalyst%20%7C%20visionOS-blue)](Package.swift)
[![Linux](https://img.shields.io/badge/Linux-experimental-lightgrey?logo=linux&logoColor=black)](#platform-support)

SwiftKeyGen provides a Swift API for generating and managing OpenSSH-compatible keys across Apple platforms, with experimental Linux support.

> [!WARNING]
> **Experimental software.** This project is provided for **evaluation and research** only and is **not** intended for production use.  
> **Semantic versioning is not guaranteed**—breaking changes may occur in minor or patch releases. Use at your own risk.

## Features

### Key Generation
- ✅ **Ed25519** key generation (recommended)
- ✅ **ECDSA** key generation (P-256, P-384, P-521)
- ✅ RSA key generation (1024-16384 bits, multiple of 8; 3072-bit default)
- ✅ Batch key generation for multiple hosts
- ✅ Generate all key types for a single identity

### Key Management
- ✅ OpenSSH private key format with passphrase encryption
- ✅ Key format conversion and export (OpenSSH, PEM, PKCS#8, RFC4716)
- ✅ Public-key conversion from OpenSSH, RFC4716, RSA PEM, and ECDSA/Ed25519 SubjectPublicKeyInfo `PUBLIC KEY` inputs
- ✅ Import/export keys from stdin/stdout
- ✅ Import ECDSA private keys from SEC1 (EC PRIVATE KEY) PEM (unencrypted & legacy encrypted)
- ✅ Import ECDSA private keys from encrypted PKCS#8 (PBES2: AES-128/256-CBC, HMAC-SHA1/SHA256)
- ✅ Import RSA private keys from legacy encrypted PKCS#1 PEM (Proc-Type/DEK-Info)
- ✅ Import Ed25519 private keys from unencrypted PKCS#8 and legacy encrypted PEM
- ✅ Multiple fingerprint algorithms (SHA256, SHA512, MD5)
- ✅ Fingerprint randomart visualization
- ✅ Key parsing and validation
- ✅ known_hosts file management
- ✅ SSH certificate generation and verification
- ✅ Full signature verification for all key types

### Security & Platform Support
- ✅ Secure file I/O with proper permissions (0600 for private keys)
- ✅ Passphrase-protected private keys
- ✅ Full signature verification (Ed25519, RSA, ECDSA)
- ✅ RSA signatures: ssh-rsa (SHA1), rsa-sha2-256, rsa-sha2-512
- ✅ ECDSA signatures: P-256 (SHA256), P-384 (SHA384), P-521 (SHA512)
- ✅ Apple platform v26 support and experimental Linux builds

## Installation

### Swift Package Manager

Add SwiftKeyGen to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/nedithgar/SwiftKeyGen.git", from: "0.1.10")
]
```

Then add `SwiftKeyGen` to the target that uses it:

```swift
.target(
    name: "YourTarget",
    dependencies: ["SwiftKeyGen"]
)
```

## Usage

### Basic Key Generation

```swift
import SwiftKeyGen

// Generate an Ed25519 key pair (recommended)
let keyPair = try SwiftKeyGen.generateKeyPair(
    type: .ed25519,
    comment: "user@example.com"
)

// Get the public key in OpenSSH format
print(keyPair.publicKeyString)
// Output: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... user@example.com

// Get the fingerprint in different formats
print(keyPair.fingerprint())
// Output: SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

// Get fingerprint with bubble babble format (like ssh-keygen -B)
print(keyPair.fingerprint(hash: .sha256, format: .bubbleBabble))
// Output: xubem-dydek-kysom-puhev-nyroz-byduk-guzex
```

### Save Keys to Files

```swift
// Generate and save keys to files (similar to ssh-keygen)
try KeyFileManager.generateKeyPairFiles(
    type: .ed25519,
    privatePath: "~/.ssh/id_ed25519",
    publicPath: "~/.ssh/id_ed25519.pub",
    comment: "user@example.com"
)
```

### Generate Different Key Types

```swift
// RSA key (3072 bits by default)
let rsaKey = try SwiftKeyGen.generateKeyPair(type: .rsa)

// RSA with standard sizes
let rsa2048 = try SwiftKeyGen.generateKeyPair(type: .rsa, bits: 2048)
let rsa4096 = try SwiftKeyGen.generateKeyPair(type: .rsa, bits: 4096)

// RSA with arbitrary sizes (1024-16384 bits)
let rsa1536 = try SwiftKeyGen.generateKeyPair(type: .rsa, bits: 1536)
let rsa8192 = try SwiftKeyGen.generateKeyPair(type: .rsa, bits: 8192)

// ECDSA keys
let p256Key = try SwiftKeyGen.generateKeyPair(type: .ecdsa256)
let p384Key = try SwiftKeyGen.generateKeyPair(type: .ecdsa384)
let p521Key = try SwiftKeyGen.generateKeyPair(type: .ecdsa521)
```

### Parse and Validate Keys

```swift
// Parse a public key string
let publicKeyString = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... user@host"
let (keyType, keyData, comment) = try PublicKeyParser.parsePublicKey(publicKeyString)

// Calculate fingerprint from public key string
let fingerprint = try PublicKeyParser.fingerprint(from: publicKeyString)

// Detect key type
let detectedType = PublicKeyParser.detectKeyType(from: publicKeyString)
```

### Custom Fingerprint Formats

```swift
let keyPair = try SwiftKeyGen.generateKeyPair(type: .ed25519)

// SHA256 (default, OpenSSH 6.8+)
let sha256 = keyPair.fingerprint(hash: .sha256)
// Output: SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

// SHA512
let sha512 = keyPair.fingerprint(hash: .sha512)
// Output: SHA512:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

// MD5 (legacy, OpenSSH < 6.8)
let md5 = keyPair.fingerprint(hash: .md5)
// Output: xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx
```

### Reading and Managing Existing Keys

```swift
// Read a private key
let key = try KeyManager.readPrivateKey(
    from: "~/.ssh/id_ed25519",
    passphrase: "my-passphrase" // optional
)

// Get OpenSSH private-key info without decrypting the private payload
let pathInfo = try KeyManager.getKeyInfo(keyPath: "~/.ssh/id_ed25519")
// OR
let dataInfo = try KeyManager.getKeyInfo(fromData: openSSHPrivateKeyData)
// OR
let stringInfo = try KeyManager.getKeyInfo(fromPEM: openSSHPrivateKeyString)
let info = pathInfo
print("Key type: \(info.keyType)")
print("Key size: \(info.bitSize) bits")
print("Encrypted: \(info.isEncrypted)")
print("Fingerprint: \(info.fingerprint)")

// Verify a passphrase
let isValid = KeyManager.verifyPassphrase(
    keyPath: "~/.ssh/id_ed25519",
    passphrase: "test-pass"
)
```

## Key Types and Recommendations

### Ed25519 (Recommended)
- Best security/performance ratio
- Fixed 256-bit keys
- Small public keys
- Fast signature generation/verification

### RSA
- Wide compatibility
- Supported sizes: Any size from 1024 to 16384 bits (must be multiple of 8)
- Default: 3072 bits (following OpenSSH 9.0+)
- On Apple platforms, generation, signing, and verification use Security.framework through 8192 bits in both Debug and Release. Generated keys are exportable for SSH use and are never automatically saved to the Keychain.
- Sizes from 8200 through 16384 bits on Apple platforms and all supported sizes on platforms without Security.framework use Swift and BigInt. The Swift implementation searches for two primes in parallel and uses Montgomery exponentiation.
- Backend selection happens before each operation. A native error or an invalid signature never triggers a retry in Swift.

#### Testing RSA performance

Xcode's normal Test action (⌘U) uses the same backend selection as the app. No build settings or binary dependencies are required. OpenSSH passphrase protection still runs bcrypt_pbkdf in Swift for every key type, with the requested number of rounds.

To benchmark the two implementations directly on macOS, run the comparison alone in Release.

```bash
SWIFTKEYGEN_RSA_SAMPLES=31 swift test -c release --filter RSAPerformanceIntegrationTests
```

The benchmark alternates backends after a warm-up and prints CSV timings for 2048, 3072, and 4096 bits. It includes the native backend's key export and import costs. It excludes OpenSSH serialization, passphrase protection, and disk I/O. Compare medians across many keys because prime search times vary.

For optional profiling with `xcodebuild test`, [OptimizedCryptoDebug.xcconfig](Configurations/OptimizedCryptoDebug.xcconfig) compiles only SwiftKeyGen and BigInt with `-O` in Debug. [OptimizedAppTests.xcconfig](Configurations/OptimizedAppTests.xcconfig) also disables coverage counters for those two modules. Both retain the `DEBUG` condition but disable Swift `assert` checks in the optimized modules. These overrides apply only when supplied with `-xcconfig`.

### ECDSA
- Good performance
- Three NIST curves: P-256, P-384, P-521
- Smaller keys than RSA

## Security Considerations

- Private keys are written with `0600` permissions (owner read/write only)
- Public keys are written with `0644` permissions (owner write, all read)
- Uses secure random number generation
- RSA private components are accessible in memory for serialization. The experimental Swift backend uses variable-time BigInt operations and has not been independently audited. Its signing and decryption operations use fresh blinding factors and check the result with the public key. Raw RSA helpers bypass these protections.

## Platform Support

- Apple platform baselines are v26 for macOS, iOS, tvOS, watchOS, Mac Catalyst, and visionOS (see `Package.swift`).
- Linux support is experimental. CI builds and tests on Ubuntu with Swift 6.2, but the package is primarily configured around contemporary Apple SDKs.

### Passphrase Protection

```swift
// Generate key with passphrase
try KeyFileManager.generateKeyPairFiles(
    type: .ed25519,
    privatePath: "~/.ssh/id_ed25519",
    comment: "user@example.com",
    passphrase: "my-secure-passphrase"
)

// Change passphrase on existing key
try KeyManager.changePassphrase(
    keyPath: "~/.ssh/id_ed25519",
    oldPassphrase: "old-pass",
    newPassphrase: "new-pass"
)

// Remove passphrase
try KeyManager.removePassphrase(
    keyPath: "~/.ssh/id_ed25519",
    currentPassphrase: "current-pass"
)

// Update key comment
try KeyManager.updateComment(
    keyPath: "~/.ssh/id_ed25519",
    passphrase: "pass", // required if key is encrypted; optional otherwise
    newComment: "new-comment@example.com"
)
```

### Programmatic OpenSSH Serialization

SwiftKeyGen exposes a high-level API to serialize private keys into the OpenSSH proprietary format (openssh-key-v1). When a non-empty passphrase is provided, you can select an authenticated/encryption cipher via a type-safe `EncryptionCipher` wrapper.

```swift
import SwiftKeyGen

let key = try SwiftKeyGen.generateKey(type: .ed25519, comment: "me@example.com")

// Unencrypted (cipher = "none")
let unencrypted = try OpenSSHPrivateKey.serialize(key: key)

// Encrypted with default cipher (currently aes256-ctr)
let encryptedDefault = try OpenSSHPrivateKey.serialize(
    key: key,
    passphrase: "secret"
)

// Encrypted with an explicit cipher (typed EncryptionCipher)
let encryptedGCM = try OpenSSHPrivateKey.serialize(
    key: key,
    passphrase: "secret",
    cipher: .aes256gcm
)
```

Supported ciphers (OpenSSH names):

- `.aes128ctr` ("aes128-ctr")
- `.aes192ctr` ("aes192-ctr")
- `.aes256ctr` ("aes256-ctr")
- `.aes128cbc` ("aes128-cbc")
- `.aes192cbc` ("aes192-cbc")
- `.aes256cbc` ("aes256-cbc")
- `.aes128gcm` ("aes128-gcm@openssh.com")
- `.aes256gcm` ("aes256-gcm@openssh.com")
- `.des3cbc` ("3des-cbc")
- `.chacha20poly1305` ("chacha20-poly1305@openssh.com")

Notes:

- To produce an unencrypted key, pass `nil` or an empty string for `passphrase`; the format will set cipher to `none` automatically.
- The `swiftkeygen` CLI still accepts `-Z/--cipher` as a string (e.g., `aes256-ctr`) and validates it against the same set, mapping it to `EncryptionCipher` internally.

### Key Format Conversion

```swift
let key = try SwiftKeyGen.generateKey(type: .ed25519)

// Convert to PEM format
let pem = try KeyConverter.toPEM(key: key)

// Convert to RFC4716 format (SSH2 public key)
let rfc4716 = try KeyConverter.toRFC4716(key: key)

// Export in multiple formats
let paths = try KeyConverter.exportKey(
    key,
    formats: [.openssh, .pem, .pkcs8, .rfc4716],
    basePath: "~/.ssh/mykey"
)
```

#### Import/Export with stdin/stdout

```swift
// Read key from stdin
let keyData = try KeyFileManager.readFromStdin()

// Write key to stdout
KeyFileManager.writeStringToStdout(key.publicKeyString())

// Use "-" as filename for stdin/stdout
try KeyFileManager.writeKey(keyPair, to: "-", type: .publicKey)
```

#### RFC4716 Format Support

```swift
// Parse RFC4716 format public key
let rfc4716String = """
---- BEGIN SSH2 PUBLIC KEY ----
Comment: "user@example.com"
AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
---- END SSH2 PUBLIC KEY ----
"""

let parsed = try PublicKeyParser.parseRFC4716(rfc4716String)
print("Key type: \(parsed.type)")
print("Comment: \(parsed.comment ?? "none")")

// Convert between formats
let options = KeyConversionManager.ConversionOptions(
    toFormat: .rfc4716,
    fromFormat: .openssh,
    input: "~/.ssh/id_ed25519.pub",
    output: "~/.ssh/id_ed25519.rfc"
)
try KeyConversionManager.convertKey(options: options)
```

#### PEM/PKCS#8 Import Support

```swift
// Parse RSA public key from PEM format
let rsaPublicPEM = """
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAxG6eSjsaTT+PPHobLU5fanucnQ4fKjtMXWadqZGjKnKz1o1hFSb6
QpXW5vVphJ/bCZ2dcSflWnvCpmEQbRhJZBV+hG8n9CL2d6TqJmzR8fK3U2Sk4SJy
...
-----END RSA PUBLIC KEY-----
"""

let rsaPublicKey = try PEMParser.parseRSAPublicKey(rsaPublicPEM)
print(rsaPublicKey.publicKeyString()) // OpenSSH format

// Parse RSA private key from PEM format - SUPPORTED!
let rsaPrivatePEM = """
-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0FPqri0cb2JZf
...
-----END RSA PRIVATE KEY-----
"""

let rsaPrivateKey = try PEMParser.parseRSAPrivateKey(rsaPrivatePEM)
print(rsaPrivateKey.publicKeyString()) // Extract public key

// Parse ECDSA private key from PEM format - SUPPORTED (unencrypted & legacy OpenSSL-encrypted)!
let ecdsaPrivatePEM = """
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIIGLlamZU9Z83D3g8VsmdqKhu5u47L4RjSXNe3zxQNXPoAoGCCqGSM49
...
-----END EC PRIVATE KEY-----
"""

let ecdsaPrivateKey = try PEMParser.parseECDSAPrivateKey(ecdsaPrivatePEM)
print(ecdsaPrivateKey.publicKeyString()) // Extract public key

// Ed25519 private key OpenSSH format is fully supported through KeyManager/OpenSSHPrivateKey.
// PEM import:
// - Unencrypted PKCS#8 (PRIVATE KEY): supported
// - Legacy OpenSSL-encrypted PEM (Proc-Type/DEK-Info): supported
// - PBES2 encrypted PKCS#8 (ENCRYPTED PRIVATE KEY): not currently exposed through PEMParser.parseEd25519PrivateKey
let ed25519Private = try PEMParser.parseEd25519PrivateKey(ed25519PEM)

// Parse ECDSA public key from SubjectPublicKeyInfo (PUBLIC KEY) PEM
let ecdsaSPKI = """
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEW3MgvL1V6nh5Fc3YlVJdQi4XQVQZ
Y8VlhTwnDlJZw1D6XB5bEoqFmL0y6kLPFPWNNXaR8HHM86Y7A1A1vBHZ2g==
-----END PUBLIC KEY-----
"""

let ecdsaPublicKey = try PEMParser.parseECDSAPublicKey(ecdsaSPKI)
print(ecdsaPublicKey.publicKeyString()) // OpenSSH format

// Parse Ed25519 public key from SubjectPublicKeyInfo (PUBLIC KEY) PEM
let ed25519SPKI = """
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4L7SfV2U=
-----END PUBLIC KEY-----
"""

let ed25519Key = try PEMParser.parseEd25519PublicKey(ed25519SPKI)
print(ed25519Key.publicKeyString()) // OpenSSH format

// Automatic format detection and conversion
let detected = try KeyConversionManager.detectFormat(from: pemString)
print("Detected format: \(detected)")
```

### Randomart Visualization

```swift
let key = try SwiftKeyGen.generateKey(type: .ed25519)
let art = RandomArt.generate(for: key)
print(art)
// Output:
// +---[ED25519 256]---+
// |          ...o   |
// |       .   .. .  |
// |      = + .  * o |
// |   . = B + .. E  |
// |    + o S o .    |
// |       o o .     |
// |        .        |
// |                 |
// |                 |
// +-------------------+
```

### Known Hosts Management

```swift
let knownHosts = KnownHostsManager()

// Add a host
try knownHosts.addHost(hostname: "example.com", key: hostKey)

// Verify a host key
let result = try knownHosts.verifyHost("example.com", key: presentedKey)
switch result {
case .valid:
    print("Host key verified")
case .mismatch:
    print("WARNING: Host key has changed!")
case .unknown:
    print("Unknown host")
}

// Hash all hostnames for privacy
try knownHosts.hashHostnames()
```

### Batch Key Generation

```swift
// Generate keys for multiple hosts
let hosts = ["server1", "server2", "server3"]
let results = try await BatchKeyGenerator.generateForHosts(
    hosts: hosts,
    keyType: .ed25519,
    outputDirectory: "~/.ssh/keys/"
)

// Generate all key types for one identity
let allTypes = try await BatchKeyGenerator.generateAllTypes(
    identity: "user@example.com",
    outputDirectory: "~/.ssh/"
)
```

Note:
- Programmatic conversion to PEM/PKCS#8 requires a private key instance (as shown above).
- The CLI `convert` command converts public keys from OpenSSH, RFC4716, RSA PEM, or ECDSA/Ed25519 SubjectPublicKeyInfo `PUBLIC KEY` input to OpenSSH or RFC4716 output. Exporting private keys to PEM/PKCS#8 via CLI is not supported; use `KeyConverter` with a private key instance.

### SSH Certificate Operations

#### Create Certificate Authority (CA)

```swift
// Generate a CA key pair (supports Ed25519, RSA, and ECDSA)
let caKey = try SwiftKeyGen.generateKeyPair(
    type: .ed25519,  // or .rsa, .ecdsa256, .ecdsa384, .ecdsa521
    comment: "organization-ca@example.com"
)

// Save CA keys
try KeyFileManager.generateKeyPairFiles(
    type: .ed25519,
    privatePath: "~/.ssh/ca_key",
    publicPath: "~/.ssh/ca_key.pub",
    comment: "organization-ca@example.com"
)
```

#### Sign User Certificates

```swift
// Load CA key
let caKey = try KeyManager.readPrivateKey(
    from: "~/.ssh/ca_key",
    passphrase: "ca-passphrase"
)

// Generate or load user key
let userKey = try SwiftKeyGen.generateKey(type: .ed25519)

// Sign user certificate
let userCert = try CertificateAuthority.signCertificate(
    publicKey: userKey,
    caKey: caKey,
    keyId: "john.doe",
    principals: ["john", "jdoe"],
    validFrom: Date(),
    validTo: Date().addingTimeInterval(30 * 24 * 60 * 60), // 30 days
    certificateType: .user,
    extensions: [
        .permitX11Forwarding,
        .permitAgentForwarding,
        .permitPortForwarding,
        .permitPty,
        .permitUserRc
    ]
)

// Save certificate
try CertificateManager.saveCertificate(
    userCert,
    to: "~/.ssh/id_ed25519-cert.pub",
    comment: "john.doe@example.com"
)
```

#### Sign Host Certificates

```swift
// Sign host certificate with wildcards
let hostCert = try CertificateAuthority.signCertificate(
    publicKey: hostKey,
    caKey: caKey,
    keyId: "web-server-01",
    principals: ["web.example.com", "*.example.com"],
    serial: 1001,
    validFrom: Date(),
    validTo: Date().addingTimeInterval(365 * 24 * 60 * 60), // 1 year
    certificateType: .host
)
```

#### Select Certificate Permissions

Omit `extensions` or pass `nil` for the five standard user permissions: X11,
agent and port forwarding, PTY, and user rc. Explicit `[]` now means no
extensions; callers that previously passed `[]` for defaults must migrate to
omission or `nil`. Host certificates have no defaults but retain explicit extensions.

```swift
let defaultCert = try CertificateManager.createUserCertificate(
    publicKey: userKey, caKey: caKey, username: "alice"
)
let allOffCert = try CertificateManager.createUserCertificate(
    publicKey: userKey, caKey: caKey, username: "alice", extensions: []
)
let ptyOnlyCert = try CertificateManager.createUserCertificate(
    publicKey: userKey, caKey: caKey, username: "alice", extensions: [.permitPty]
)
```

`CertificateAuthority.signCertificate` accepts the same selections. Empty
extensions match plain `ssh-keygen -O clear`'s extension set and PTY-only matches
`-O clear -O permit-pty`, without separately supplied custom extensions. This API
selects extensions, not all CLI flag side effects: critical options remain
independent, including force-command, source-address, and verify-required.

#### Add Certificate Restrictions

```swift
// Create restricted user certificate
let restrictedCert = try CertificateManager.createUserCertificate(
    publicKey: userKey,
    caKey: caKey,
    username: "contractor",
    validityDays: 7,
    forceCommand: "/usr/bin/git-shell",
    sourceAddress: "203.0.113.0/24"
)
```

#### Verify Certificates

```swift
// Read and verify a certificate
let cert = try CertificateManager.readCertificate(
    from: "~/.ssh/id_ed25519-cert.pub"
)

// Verify certificate validity (supports RSA, ECDSA, and Ed25519 CA signatures)
let result = CertificateVerifier.verifyCertificate(
    cert,
    caKey: caKey,  // Can be any key type: Ed25519, RSA, or ECDSA
    options: CertificateVerificationOptions()
)

switch result {
case .valid:
    print("Certificate is valid")
case .expired:
    print("Certificate has expired")
case .invalidSignature:
    print("Certificate signature is invalid")
case .invalidPrincipal:
    print("Principal not authorized")
default:
    print("Certificate verification failed")
}

// Verify for specific host
let hostResult = CertificateManager.verifyCertificateForHost(
    cert,
    hostname: "web.example.com",
    caKey: caKey
)

// Verify for specific user
let userResult = CertificateManager.verifyCertificateForUser(
    cert,
    username: "john",
    caKey: caKey
)
```

#### Display Certificate Information

```swift
// Parse and display certificate info
let certInfo = try CertificateManager.parseCertificateString(
    "ssh-ed25519-cert-v01@openssh.com AAAAA..."
)
print(certInfo)
// Output:
// Type: ssh-ed25519-cert-v01@openssh.com user certificate
// Key ID: "john.doe"
// Serial: 12345
// Valid: from 2024-01-01T00:00:00 to 2024-01-31T23:59:59
// Principals:
//     john
//     jdoe
// Critical Options:
//     (none)
// Extensions:
//     permit-X11-forwarding
//     permit-agent-forwarding
//     permit-port-forwarding
//     permit-pty
//     permit-user-rc
// Signing CA: ssh-ed25519 SHA256:...
```

#### Batch Certificate Generation

```swift
// Generate certificates for multiple hosts
let hosts = ["web01", "web02", "db01"]
let results = try CertificateManager.generateCertificatesForHosts(
    hosts: hosts,
    caKeyPath: "~/.ssh/host_ca_key",
    keyType: .ed25519,
    outputDirectory: "/etc/ssh/",
    validityDays: 365
)

for (host, certPath) in results {
    print("Generated certificate for \(host): \(certPath)")
}

```

#### Signature Verification

SwiftKeyGen supports full signature verification for all key types:

```swift
// Prepare message data
let messageData: Data = ...

// RSA public-key verification (SSH-formatted signature)
let rsaKey = try RSAKeyGenerator.generate(bits: 2048)
let rsaPublic = rsaKey.publicOnlyKey() // any SSHPublicKey
// 'signatureFromPeer' must be SSH-formatted (type + blob), e.g. "rsa-sha2-256"
let rsaValid = try rsaPublic.verify(signature: signatureFromPeer, for: messageData)
// Supports: ssh-rsa (SHA1), rsa-sha2-256, rsa-sha2-512

// ECDSA public-key verification (SSH-formatted signature)
let ecdsaKey = try ECDSAKeyGenerator.generateP256()
let ecdsaPublic = ecdsaKey.publicOnlyKey() // any SSHPublicKey
// 'signatureFromPeerECDSA' must be SSH-formatted with r,s and matching curve type
let ecdsaValid = try ecdsaPublic.verify(signature: signatureFromPeerECDSA, for: messageData)
// Supports: P-256 (SHA256), P-384 (SHA384), P-521 (SHA512)

// Public-key-only verification (generic)
let pub: any SSHPublicKey = rsaKey.publicOnlyKey()
let canVerify = try pub.verify(signature: signatureFromPeer, for: messageData)
```

## Roadmap

- [x] SSH certificate generation and signing
- [x] Full signature verification (RSA, ECDSA, Ed25519)
~~- [ ] DSA key support (legacy)~~
- [ ] KRL (Key Revocation List) support
- [ ] FIDO/U2F security key support
- [ ] Moduli generation for DH groups
- [ ] SSH agent integration

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the LICENSE file for details.
