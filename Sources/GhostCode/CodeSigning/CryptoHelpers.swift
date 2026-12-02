import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

public enum CryptoHelpers {
    public static func sha256(_ data: Data) -> Data {
        data.withUnsafeBytes { sha256($0) }
    }

    public static func sha256(_ buffer: UnsafeRawBufferPointer) -> Data {
        #if canImport(CryptoKit)
        return Data(CryptoKit.SHA256.hash(bufferPointer: buffer))
        #else
        return NativeSHA256.hash(Data(buffer))
        #endif
    }

    public static func sha256(into destination: UnsafeMutableRawPointer, buffer: UnsafeRawBufferPointer) {
        #if canImport(CryptoKit)
        var hasher = CryptoKit.SHA256()
        hasher.update(bufferPointer: buffer)
        let digest = hasher.finalize()
        withUnsafeBytes(of: digest) { src in
            if let base = src.baseAddress {
                destination.copyMemory(from: base, byteCount: 32)
            }
        }
        #else
        let digest = NativeSHA256.hash(Data(buffer))
        digest.withUnsafeBytes { src in
            if let base = src.baseAddress {
                destination.copyMemory(from: base, byteCount: 32)
            }
        }
        #endif
    }

    public static func sha1(_ data: Data) -> Data {
        data.withUnsafeBytes { sha1($0) }
    }

    public static func sha1(_ buffer: UnsafeRawBufferPointer) -> Data {
        #if canImport(CryptoKit)
        return Data(Insecure.SHA1.hash(bufferPointer: buffer))
        #else
        return NativeSHA1.hash(Data(buffer))
        #endif
    }

    public static func sha1(into destination: UnsafeMutableRawPointer, buffer: UnsafeRawBufferPointer) {
        #if canImport(CryptoKit)
        var hasher = Insecure.SHA1()
        hasher.update(bufferPointer: buffer)
        let digest = hasher.finalize()
        withUnsafeBytes(of: digest) { src in
            if let base = src.baseAddress {
                destination.copyMemory(from: base, byteCount: 20)
            }
        }
        #else
        let digest = NativeSHA1.hash(Data(buffer))
        digest.withUnsafeBytes { src in
            if let base = src.baseAddress {
                destination.copyMemory(from: base, byteCount: 20)
            }
        }
        #endif
    }
}

// MARK: - Native SHA-256 for non-Darwin environments (Zero-Dependency)

public enum NativeSHA256 {
    private static let K: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]

    public static func hash(_ data: Data) -> Data {
        var h0: UInt32 = 0x6a09e667
        var h1: UInt32 = 0xbb67ae85
        var h2: UInt32 = 0x3c6ef372
        var h3: UInt32 = 0xa54ff53a
        var h4: UInt32 = 0x510e527f
        var h5: UInt32 = 0x9b05688c
        var h6: UInt32 = 0x1f83d9ab
        var h7: UInt32 = 0x5be0cd19

        var message = data
        let bitLength = UInt64(data.count) * 8

        // Pad message: append 0x80, then 0x00 until count % 64 == 56
        message.append(0x80)
        while (message.count % 64) != 56 {
            message.append(0x00)
        }

        // Append 64-bit big-endian length
        var beLength = bitLength.bigEndian
        withUnsafeBytes(of: &beLength) { message.append(contentsOf: $0) }

        // Process each 64-byte chunk
        var w = [UInt32](repeating: 0, count: 64)
        for chunkStart in stride(from: 0, to: message.count, by: 64) {
            for i in 0..<16 {
                let offset = chunkStart + i * 4
                w[i] = message.withUnsafeBytes { raw in
                    UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
                }
            }

            for i in 16..<64 {
                let s0 = (w[i - 15] &>> 7 | w[i - 15] &<< 25) ^
                         (w[i - 15] &>> 18 | w[i - 15] &<< 14) ^
                         (w[i - 15] &>> 3)
                let s1 = (w[i - 2] &>> 17 | w[i - 2] &<< 15) ^
                         (w[i - 2] &>> 19 | w[i - 2] &<< 13) ^
                         (w[i - 2] &>> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }

            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4
            var f = h5
            var g = h6
            var h = h7

            for i in 0..<64 {
                let s1 = (e &>> 6 | e &<< 26) ^ (e &>> 11 | e &<< 21) ^ (e &>> 25 | e &<< 7)
                let ch = (e & f) ^ ((~e) & g)
                let temp1 = h &+ s1 &+ ch &+ K[i] &+ w[i]
                let s0 = (a &>> 2 | a &<< 30) ^ (a &>> 13 | a &<< 19) ^ (a &>> 22 | a &<< 10)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = s0 &+ maj

                h = g
                g = f
                f = e
                e = d &+ temp1
                d = c
                c = b
                b = a
                a = temp1 &+ temp2
            }

            h0 = h0 &+ a
            h1 = h1 &+ b
            h2 = h2 &+ c
            h3 = h3 &+ d
            h4 = h4 &+ e
            h5 = h5 &+ f
            h6 = h6 &+ g
            h7 = h7 &+ h
        }

        var result = Data()
        let parts = [h0.bigEndian, h1.bigEndian, h2.bigEndian, h3.bigEndian, h4.bigEndian, h5.bigEndian, h6.bigEndian, h7.bigEndian]
        for var part in parts {
            withUnsafeBytes(of: &part) { result.append(contentsOf: $0) }
        }
        return result
    }
}

// MARK: - Native SHA-1 for non-Darwin environments (Zero-Dependency)

public enum NativeSHA1 {
    public static func hash(_ data: Data) -> Data {
        var h0: UInt32 = 0x67452301
        var h1: UInt32 = 0xEFCDAB89
        var h2: UInt32 = 0x98BADCFE
        var h3: UInt32 = 0x10325476
        var h4: UInt32 = 0xC3D2E1F0

        var message = data
        let bitLength = UInt64(data.count) * 8

        // Pad message: append 0x80, then 0x00 until count % 64 == 56
        message.append(0x80)
        while (message.count % 64) != 56 {
            message.append(0x00)
        }

        // Append 64-bit big-endian length
        var beLength = bitLength.bigEndian
        withUnsafeBytes(of: &beLength) { message.append(contentsOf: $0) }

        // Process each 64-byte chunk
        var w = [UInt32](repeating: 0, count: 80)
        for chunkStart in stride(from: 0, to: message.count, by: 64) {
            for i in 0..<16 {
                let offset = chunkStart + i * 4
                w[i] = message.withUnsafeBytes { raw in
                    UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
                }
            }

            for i in 16..<80 {
                let val = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]
                w[i] = (val &<< 1) | (val &>> 31)
            }

            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4

            for i in 0..<80 {
                let f: UInt32
                let k: UInt32
                if i < 20 {
                    f = (b & c) | ((~b) & d)
                    k = 0x5A827999
                } else if i < 40 {
                    f = b ^ c ^ d
                    k = 0x6ED9EBA1
                } else if i < 60 {
                    f = (b & c) | (b & d) | (c & d)
                    k = 0x8F1BBCDC
                } else {
                    f = b ^ c ^ d
                    k = 0xCA62C1D6
                }

                let rotlA5 = (a &<< 5) | (a &>> 27)
                let temp = rotlA5 &+ f &+ e &+ k &+ w[i]
                e = d
                d = c
                c = (b &<< 30) | (b &>> 2)
                b = a
                a = temp
            }

            h0 = h0 &+ a
            h1 = h1 &+ b
            h2 = h2 &+ c
            h3 = h3 &+ d
            h4 = h4 &+ e
        }

        var result = Data()
        let parts = [h0.bigEndian, h1.bigEndian, h2.bigEndian, h3.bigEndian, h4.bigEndian]
        for var part in parts {
            withUnsafeBytes(of: &part) { result.append(contentsOf: $0) }
        }
        return result
    }
}

