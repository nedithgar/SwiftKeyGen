import Foundation

struct ASN1Parser {
    let data: Data
    var offset = 0
    
    init(data: Data) {
        // All offsets in this parser are relative to the start of this DER value.
        self.data = data.startIndex == 0 ? data : Data(data)
    }
    
    // Check if there's more data to parse
    var hasMoreData: Bool {
        return offset < data.count
    }
    
    mutating func parseRSAPublicKey() throws -> (modulus: Data, exponent: Data) {
        // RSA public keys in SubjectPublicKeyInfo format
        // SEQUENCE {
        //   SEQUENCE {
        //     OBJECT IDENTIFIER rsaEncryption
        //     NULL
        //   }
        //   BIT STRING {
        //     SEQUENCE {
        //       INTEGER modulus
        //       INTEGER publicExponent
        //     }
        //   }
        // }
        
        // Parse outer SEQUENCE
        guard offset < data.count, data[offset] == 0x30 else {
            throw SSHKeyError.invalidKeyData
        }
        offset += 1
        _ = try parseLength()
        
        // Parse algorithm identifier SEQUENCE
        guard offset < data.count, data[offset] == 0x30 else {
            throw SSHKeyError.invalidKeyData
        }
        offset += 1
        let algIdLength = try parseLength()
        
        // Skip the algorithm identifier content
        guard algIdLength <= data.count - offset else { throw SSHKeyError.invalidKeyData }
        offset += algIdLength
        
        // Parse BIT STRING
        guard offset < data.count, data[offset] == 0x03 else {
            throw SSHKeyError.invalidKeyData
        }
        offset += 1
        _ = try parseLength()
        
        // Skip bit string padding byte
        guard offset < data.count else {
            throw SSHKeyError.invalidKeyData
        }
        offset += 1
        
        // Parse inner SEQUENCE containing modulus and exponent
        guard offset < data.count, data[offset] == 0x30 else {
            throw SSHKeyError.invalidKeyData
        }
        offset += 1
        _ = try parseLength()
        
        // Parse modulus
        guard let modulus = try parseInteger() else {
            throw SSHKeyError.invalidKeyData
        }
        
        // Parse exponent
        guard let exponent = try parseInteger() else {
            throw SSHKeyError.invalidKeyData
        }
        
        return (modulus: modulus, exponent: exponent)
    }
    
    mutating func skipSequence() throws {
        guard offset < data.count, data[offset] == 0x30 else {
            throw SSHKeyError.invalidKeyData
        }
        offset += 1
        let length = try parseLength()
        guard length <= data.count - offset else { throw SSHKeyError.invalidKeyData }
        offset += length
    }
    
    
    mutating func parseLength() throws -> Int {
        guard offset < data.count else {
            throw SSHKeyError.invalidKeyData
        }
        
        let firstByte = data[offset]
        offset += 1
        
        if firstByte < 0x80 { return Int(firstByte) }

        // DER permits only the shortest definite length. Accumulate in UInt
        // and check that computing the end offset will fit even on 32-bit hosts.
        let count = Int(firstByte & 0x7f)
        guard count > 0, count <= MemoryLayout<UInt>.size,
              count <= data.count - offset, data[offset] != 0 else {
            throw SSHKeyError.invalidKeyData
        }
        var length: UInt = 0
        for _ in 0..<count {
            length = (length << 8) | UInt(data[offset])
            offset += 1
        }
        guard length >= 128, length <= UInt(Int.max - offset) else {
            throw SSHKeyError.invalidKeyData
        }
        return Int(length)
    }
    
    // MARK: - Additional Parsing Methods for PEM Support
    
    mutating func parseSequence() throws -> Data? {
        guard offset < data.count, data[offset] == 0x30 else {
            return nil
        }
        offset += 1
        
        let length = try parseLength()
        guard offset + Int(length) <= data.count else {
            throw SSHKeyError.invalidKeyData
        }
        
        let sequenceData = data.subdata(in: offset..<offset+Int(length))
        offset += Int(length)
        
        return sequenceData
    }
    
    mutating func parseInteger() throws -> Data? {
        guard offset < data.count, data[offset] == 0x02 else {
            return nil
        }
        offset += 1
        
        let length = try parseLength()
        guard length <= data.count - offset else {
            throw SSHKeyError.invalidKeyData
        }

        let integerData = data.subdata(in: offset..<(offset + length))
        offset += length
        
        return integerData
    }
    
    mutating func parseObjectIdentifier() throws -> Data? {
        guard offset < data.count, data[offset] == 0x06 else {
            return nil
        }
        offset += 1
        
        let length = try parseLength()
        guard offset + Int(length) <= data.count else {
            throw SSHKeyError.invalidKeyData
        }
        
        let oidData = data.subdata(in: offset..<offset+Int(length))
        offset += Int(length)
        
        return oidData
    }
    
    mutating func parseBitString() throws -> Data? {
        guard offset < data.count, data[offset] == 0x03 else {
            return nil
        }
        offset += 1
        
        let length = try parseLength()
        guard length >= 1, length <= data.count - offset else {
            throw SSHKeyError.invalidKeyData
        }
        
        // Skip the padding byte
        offset += 1
        
        // Return the actual bit string data (minus the padding byte)
        let bitStringData = data.subdata(in: offset..<offset+Int(length-1))
        offset += Int(length - 1)
        
        return bitStringData
    }
    
    mutating func parseNull() throws -> Bool {
        guard offset + 2 <= data.count,
              data[offset] == 0x05,
              data[offset + 1] == 0x00 else {
            return false
        }
        offset += 2
        return true
    }
    
    mutating func parseOctetString() throws -> Data? {
        guard offset < data.count, data[offset] == 0x04 else {
            return nil
        }
        offset += 1
        
        let length = try parseLength()
        guard offset + Int(length) <= data.count else {
            throw SSHKeyError.invalidKeyData
        }
        
        let octetStringData = data.subdata(in: offset..<offset+Int(length))
        offset += Int(length)
        
        return octetStringData
    }
}
