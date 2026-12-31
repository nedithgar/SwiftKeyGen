import BigInt
import Crypto
import Foundation
import Testing
@testable import SwiftKeyGen

@Suite("RSA Montgomery exponentiation", .tags(.unit, .rsa))
struct RSAMontgomeryUnitTests {
    @Test("Matches BigUInt across word and window boundaries", arguments: [
        5, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 516
    ])
    func modularPowers(bits: Int) {
        let boundary = BigUInt(1) << bits
        let modulus = boundary - 3
        // Include a larger-than-modulus base, a carry chain and an exponent
        // with an extra word and embedded zero windows.
        let base = boundary * boundary - 1
        let exponent = (boundary << 3) + 0xf0a5
        #expect(RSAMontgomery.power(base, exponent: exponent, modulus: modulus)
                == base.power(exponent, modulus: modulus))
        #expect(RSAMontgomery.power(modulus - 1, exponent: 2, modulus: modulus) == 1)
        #expect(RSAMontgomery.power(modulus, exponent: 1, modulus: modulus) == 0)
        #expect(RSAMontgomery.power(0, exponent: 0, modulus: modulus) == 1)
        let key = Insecure.RSA.PublicKey(n: modulus, e: 65537)
        #expect(Insecure.RSA.rawEncrypt(base % modulus, with: key) == base.power(65537, modulus: modulus))
    }

    @Test("Raw RSA known answer with either prime order")
    func rawRSA() {
        let message: BigUInt = 65
        let ciphertext: BigUInt = 2790
        for (p, q) in [(61, 53), (53, 61)] {
            let key = Insecure.RSA.PrivateKey(n: 3233, e: 17, d: 2753, p: BigUInt(p), q: BigUInt(q))
            #expect(Insecure.RSA.rawEncrypt(message, with: key.publicKey) == ciphertext)
            #expect(Insecure.RSA.rawDecrypt(ciphertext, with: key) == message)
        }
    }

    @Test("Wycheproof RSA-2048 SHA-256 signature over an empty message")
    func knownSignature() throws {
        // swift-crypto 5.2.0, CryptoExtrasVectors/rsa_signature_2048_sha256_test.json, tcId 1.
        let modulus = try #require(Data(hexString:
            "00a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e637f9746d3f7caf" +
            "d31878d80325b6ef5a1700f65903b469429e89d6eac8845097b5ab393189db92512ed8a7711a1253" +
            "facd20f79c15e8247f3d3e42e46e48c98e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26" +
            "f490ed81299615d9814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece" +
            "6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a1969816f48698bcb" +
            "ba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1a45d12569a62807d3b9a02e5a530e773" +
            "066f453d1f5b4c2e9cf7820283f742b9d5"
        ))
        let signature = try #require(Data(hexString:
            "840f5dac53106dd1f9c57219224cf51289290c42f20466875ba8e830ac5690e541536fcc8ab03b73" +
            "1f82bf66d83f194e7e180b3963ec7a2f3f7904a7ce49aed47da4d4b79421eaf937d301b3e6961692" +
            "97b797c32c076a12be4de0b58e003c5123051a84a10c62f8dac2f42a8640008eb3c7cccd6760ff5b" +
            "51b689763922582845f048fb8150e5a7a6ca2eccc7bdc85349ad5b26c52137a79fa3fe5c29ab5cd7" +
            "615013219c1941b6708e9c3c23feff5febaf0c8ebca5750b54e3e6e99a3e876b396f27860b7f3ec4" +
            "e9191703c6332d944f6f69751167680c79c4f6b57f1cc8755d24b6ec158ccdbacdb23107a33cb6b3" +
            "32516c13274d1f9dccc21dced869e486"
        ))
        let key = try Insecure.RSA.PublicKey(modulus: modulus, exponent: Data([1, 0, 1]))
        #expect(Insecure.RSA.Portable.verify(signature, for: Data(), with: key, hashAlgorithm: .sha256))
        #expect(!Insecure.RSA.Portable.verify(signature, for: Data([1]), with: key, hashAlgorithm: .sha256))
        #expect(try Insecure.RSA.verify(signature, for: Data(), with: key))
        #expect(try !Insecure.RSA.verify(signature, for: Data([1]), with: key))
        #expect(try !Insecure.RSA.verify(Data([0]) + signature, for: Data(), with: key))
        #expect(try !Insecure.RSA.verify(key.modulusData, for: Data(), with: key))
    }
}
