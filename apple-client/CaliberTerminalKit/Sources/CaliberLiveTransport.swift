import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif
#if canImport(Network)
import Network
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Fail-closed transport errors mapped to redacted reconnect status codes.
public enum CaliberTransportError: Error, Sendable, Equatable {
    case tlsVersionDowngrade
    case pinMismatch
    case invalidCertificateChain
    case caCertificateRejected
    case handshakeFailed(String)
    case authenticationFailed(code: String, message: String)
    case connectionClosed
    case notConnected
    case invalidEndpoint
    case timeout
    case frameTooLarge
    case protocolError(String)

    public var redactedErrorCode: String {
        switch self {
        case .tlsVersionDowngrade:
            return "TLSError"
        case .pinMismatch:
            return "PinMismatch"
        case .invalidCertificateChain:
            return "TLSError"
        case .caCertificateRejected:
            return "TLSError"
        case .handshakeFailed:
            return "HandshakeFailed"
        case .authenticationFailed:
            return "AuthExpired"
        case .connectionClosed:
            return "SocketClosed"
        case .notConnected:
            return "SocketClosed"
        case .invalidEndpoint:
            return "URLError"
        case .timeout:
            return "Timeout"
        case .frameTooLarge:
            return "SocketClosed"
        case .protocolError:
            return "HandshakeFailed"
        }
    }
}

/// Fail-closed X.509 DER leaf-certificate SPKI SHA-256 verifier (zero external dependencies).
public enum CaliberSpkiPinVerifier {
    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)
    private static let basicConstraintsOid: [UInt8] = [0x55, 0x1D, 0x13]

    private struct Asn1Tlv {
        let tag: UInt8
        let tlvStart: Int
        let contentStart: Int
        let contentEnd: Int
        var tlvEnd: Int { contentEnd }
    }

    private struct Asn1DerReader {
        let bytes: [UInt8]
        var offset: Int
        let limit: Int

        init(bytes: [UInt8], start: Int = 0, limit: Int? = nil) {
            self.bytes = bytes
            self.offset = start
            self.limit = limit ?? bytes.count
        }

        var hasMore: Bool { offset < limit }

        mutating func readTlv() throws -> Asn1Tlv {
            guard offset < limit else {
                throw CaliberTransportError.invalidCertificateChain
            }
            let tlvStart = offset
            let tag = bytes[offset]
            offset += 1
            // Reject high-tag-number form not needed in X.509 cert structures here.
            guard (tag & 0x1F) != 0x1F else {
                throw CaliberTransportError.invalidCertificateChain
            }
            guard offset < limit else {
                throw CaliberTransportError.invalidCertificateChain
            }
            let firstLen = bytes[offset]
            offset += 1
            let length: Int
            if firstLen < 0x80 {
                length = Int(firstLen)
            } else if firstLen == 0x80 || firstLen == 0xFF {
                // Reject indefinite-length BER and reserved 0xFF.
                throw CaliberTransportError.invalidCertificateChain
            } else {
                let lenByteCount = Int(firstLen & 0x7F)
                guard lenByteCount >= 1, lenByteCount <= 4, lenByteCount <= (limit - offset) else {
                    throw CaliberTransportError.invalidCertificateChain
                }
                // Reject non-minimal DER length encoding (leading zero byte).
                if bytes[offset] == 0x00 {
                    throw CaliberTransportError.invalidCertificateChain
                }
                var value: UInt64 = 0
                for _ in 0..<lenByteCount {
                    value = (value << 8) | UInt64(bytes[offset])
                    offset += 1
                }
                // Reject long-form encoding for lengths representable in short form (< 128).
                guard value >= 0x80, value <= UInt64(Int.max) else {
                    throw CaliberTransportError.invalidCertificateChain
                }
                length = Int(value)
            }
            guard length <= (limit - offset) else {
                throw CaliberTransportError.invalidCertificateChain
            }
            let contentStart = offset
            let contentEnd = contentStart + length
            offset = contentEnd
            return Asn1Tlv(tag: tag, tlvStart: tlvStart, contentStart: contentStart, contentEnd: contentEnd)
        }

        mutating func expectTag(_ expected: UInt8) throws -> Asn1Tlv {
            let tlv = try readTlv()
            guard tlv.tag == expected else {
                throw CaliberTransportError.invalidCertificateChain
            }
            return tlv
        }

        func slice(of tlv: Asn1Tlv) -> Asn1DerReader {
            Asn1DerReader(bytes: bytes, start: tlv.contentStart, limit: tlv.contentEnd)
        }
    }

    public static func sha256Hex(_ data: Data) -> String {
        let digest: [UInt8]
        #if canImport(CryptoKit)
        digest = Array(SHA256.hash(data: data))
        #else
        digest = sha256PureSwift(Array(data))
        #endif
        return bytesToLowerHex(digest)
    }

    internal static func bytesToLowerHex(_ bytes: [UInt8]) -> String {
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(hexDigits[Int(b >> 4)])
            out.append(hexDigits[Int(b & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Strict ASN.1 DER parser returning the exact DER TLV bytes of `subjectPublicKeyInfo`.
    public static func extractSpkiDer(fromX509CertificateDer certDer: Data) throws -> Data {
        let bytes = Array(certDer)
        guard !bytes.isEmpty else {
            throw CaliberTransportError.invalidCertificateChain
        }
        var root = Asn1DerReader(bytes: bytes)
        let certSeq = try root.expectTag(0x30)
        guard !root.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }

        var certReader = root.slice(of: certSeq)
        let tbsSeq = try certReader.expectTag(0x30)
        _ = try certReader.expectTag(0x30) // signatureAlgorithm
        let sigValue = try certReader.expectTag(0x03) // signatureValue BIT STRING
        try validateBitString(bytes: bytes, tlv: sigValue)
        guard !certReader.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }

        var tbsReader = certReader.slice(of: tbsSeq)
        let version = try skipOptionalVersion(in: &tbsReader, bytes: bytes)
        _ = try tbsReader.expectTag(0x02) // serialNumber
        _ = try tbsReader.expectTag(0x30) // signature
        _ = try tbsReader.expectTag(0x30) // issuer
        _ = try tbsReader.expectTag(0x30) // validity
        _ = try tbsReader.expectTag(0x30) // subject
        let spkiSeq = try tbsReader.expectTag(0x30) // subjectPublicKeyInfo

        var spkiReader = tbsReader.slice(of: spkiSeq)
        _ = try spkiReader.expectTag(0x30) // AlgorithmIdentifier
        let spkBits = try spkiReader.expectTag(0x03) // subjectPublicKey BIT STRING
        try validateBitString(bytes: bytes, tlv: spkBits)
        guard !spkiReader.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }
        _ = try parseTbsTrailingFields(in: &tbsReader, bytes: bytes, version: version)

        return Data(bytes[spkiSeq.tlvStart..<spkiSeq.tlvEnd])
    }

    /// Parses X.509v3 BasicConstraints (OID 2.5.29.19). Fail-closed on malformed encodings.
    public static func isCaCertificate(x509CertificateDer certDer: Data) throws -> Bool {
        let bytes = Array(certDer)
        guard !bytes.isEmpty else {
            throw CaliberTransportError.invalidCertificateChain
        }
        var root = Asn1DerReader(bytes: bytes)
        let certSeq = try root.expectTag(0x30)
        guard !root.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }

        var certReader = root.slice(of: certSeq)
        let tbsSeq = try certReader.expectTag(0x30)
        _ = try certReader.expectTag(0x30) // signatureAlgorithm
        let sigValue = try certReader.expectTag(0x03) // signatureValue
        try validateBitString(bytes: bytes, tlv: sigValue)
        guard !certReader.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }

        var tbsReader = certReader.slice(of: tbsSeq)
        let version = try skipOptionalVersion(in: &tbsReader, bytes: bytes)
        _ = try tbsReader.expectTag(0x02) // serialNumber
        _ = try tbsReader.expectTag(0x30) // signature
        _ = try tbsReader.expectTag(0x30) // issuer
        _ = try tbsReader.expectTag(0x30) // validity
        _ = try tbsReader.expectTag(0x30) // subject
        let spkiSeq = try tbsReader.expectTag(0x30) // subjectPublicKeyInfo
        var spkiReader = tbsReader.slice(of: spkiSeq)
        _ = try spkiReader.expectTag(0x30)
        let spkBits = try spkiReader.expectTag(0x03)
        try validateBitString(bytes: bytes, tlv: spkBits)
        guard !spkiReader.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }

        return try parseTbsTrailingFields(in: &tbsReader, bytes: bytes, version: version)
    }

    private static func parseTbsTrailingFields(
        in tbsReader: inout Asn1DerReader,
        bytes: [UInt8],
        version: Int
    ) throws -> Bool {
        // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
        var isCa = false
        var sawBasicConstraints = false
        var sawIssuerUid = false
        var sawSubjectUid = false
        var sawExtensions = false

        while tbsReader.hasMore {
            let field = try tbsReader.readTlv()
            if field.tag == 0x81 {
                guard version >= 1, !sawIssuerUid, !sawSubjectUid, !sawExtensions else {
                    throw CaliberTransportError.invalidCertificateChain
                }
                try validateBitString(bytes: bytes, tlv: field)
                sawIssuerUid = true
            } else if field.tag == 0x82 {
                guard version >= 1, !sawSubjectUid, !sawExtensions else {
                    throw CaliberTransportError.invalidCertificateChain
                }
                try validateBitString(bytes: bytes, tlv: field)
                sawSubjectUid = true
            } else if field.tag == 0xA3 {
                guard version == 2, !sawExtensions else {
                    throw CaliberTransportError.invalidCertificateChain
                }
                sawExtensions = true
                var extWrapper = tbsReader.slice(of: field)
                let extsSeq = try extWrapper.expectTag(0x30)
                guard !extWrapper.hasMore else {
                    throw CaliberTransportError.invalidCertificateChain
                }
                var extsReader = extWrapper.slice(of: extsSeq)
                while extsReader.hasMore {
                    let extSeq = try extsReader.expectTag(0x30)
                    var extReader = extsReader.slice(of: extSeq)
                    let oidTlv = try extReader.expectTag(0x06)
                    let oidBytes = Array(bytes[oidTlv.contentStart..<oidTlv.contentEnd])
                    guard !oidBytes.isEmpty else {
                        throw CaliberTransportError.invalidCertificateChain
                    }
                    let nextTlv = try extReader.readTlv()
                    let valTlv: Asn1Tlv
                    if nextTlv.tag == 0x01 {
                        guard (nextTlv.contentEnd - nextTlv.contentStart) == 1 else {
                            throw CaliberTransportError.invalidCertificateChain
                        }
                        let boolByte = bytes[nextTlv.contentStart]
                        guard boolByte == 0x00 || boolByte == 0xFF else {
                            throw CaliberTransportError.invalidCertificateChain
                        }
                        valTlv = try extReader.expectTag(0x04)
                    } else if nextTlv.tag == 0x04 {
                        valTlv = nextTlv
                    } else {
                        throw CaliberTransportError.invalidCertificateChain
                    }
                    guard !extReader.hasMore else {
                        throw CaliberTransportError.invalidCertificateChain
                    }

                    if oidBytes == basicConstraintsOid {
                        guard !sawBasicConstraints else {
                            throw CaliberTransportError.invalidCertificateChain
                        }
                        sawBasicConstraints = true
                        isCa = try decodeBasicConstraintsIsCa(
                            bytes: bytes,
                            start: valTlv.contentStart,
                            limit: valTlv.contentEnd
                        )
                    }
                }
            } else {
                throw CaliberTransportError.invalidCertificateChain
            }
        }

        return isCa
    }

    public static func verifyLeafCertificateDer(
        chainDer: [Data],
        tlsProtocol: String,
        currentSpkiHex: String,
        nextSpkiHex: String?
    ) -> Result<String, CaliberTransportError> {
        guard tlsProtocol == "TLSv1.3" else {
            return .failure(.tlsVersionDowngrade)
        }
        guard chainDer.count == 1 else {
            return .failure(.invalidCertificateChain)
        }
        let leafDer = chainDer[0]
        let isCa: Bool
        do {
            isCa = try isCaCertificate(x509CertificateDer: leafDer)
        } catch {
            return .failure(.invalidCertificateChain)
        }
        if isCa {
            return .failure(.caCertificateRejected)
        }
        let spkiDer: Data
        do {
            spkiDer = try extractSpkiDer(fromX509CertificateDer: leafDer)
        } catch {
            return .failure(.invalidCertificateChain)
        }
        let peerSpkiHex = sha256Hex(spkiDer)
        let ok = CaliberAppleSwiftTermContract.verifyLeafSpkiPinOnly(
            tlsProtocol: tlsProtocol,
            certChainLength: chainDer.count,
            basicConstraintsIsCa: false,
            peerSpkiSha256Hex: peerSpkiHex,
            pinnedCurrentSpkiHex: currentSpkiHex,
            pinnedNextSpkiHex: nextSpkiHex
        )
        return ok ? .success(peerSpkiHex) : .failure(.pinMismatch)
    }

    #if canImport(Security)
    @available(iOS 15, macOS 12, *)
    public static func verifySecTrust(
        _ trust: SecTrust,
        tlsVersion: tls_protocol_version_t,
        currentSpkiHex: String,
        nextSpkiHex: String?
    ) -> Result<String, CaliberTransportError> {
        guard tlsVersion == .TLSv13 else {
            return .failure(.tlsVersionDowngrade)
        }
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else {
            return .failure(.invalidCertificateChain)
        }
        let chainDer = chain.map { SecCertificateCopyData($0) as Data }
        return verifyLeafCertificateDer(
            chainDer: chainDer,
            tlsProtocol: "TLSv1.3",
            currentSpkiHex: currentSpkiHex,
            nextSpkiHex: nextSpkiHex
        )
    }
    #endif

    private static func skipOptionalVersion(in tbsReader: inout Asn1DerReader, bytes: [UInt8]) throws -> Int {
        guard tbsReader.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }
        if bytes[tbsReader.offset] == 0xA0 {
            let verWrapper = try tbsReader.expectTag(0xA0)
            var verReader = tbsReader.slice(of: verWrapper)
            let verInt = try verReader.expectTag(0x02)
            let verLen = verInt.contentEnd - verInt.contentStart
            // DER forbids encoding the DEFAULT v1(0) explicitly.
            guard verLen == 1,
                  bytes[verInt.contentStart] == 1 || bytes[verInt.contentStart] == 2,
                  !verReader.hasMore
            else {
                throw CaliberTransportError.invalidCertificateChain
            }
            return Int(bytes[verInt.contentStart])
        }
        return 0
    }

    private static func validateBitString(bytes: [UInt8], tlv: Asn1Tlv) throws {
        let len = tlv.contentEnd - tlv.contentStart
        guard len >= 1 else {
            throw CaliberTransportError.invalidCertificateChain
        }
        let unusedBits = bytes[tlv.contentStart]
        guard unusedBits <= 7 else {
            throw CaliberTransportError.invalidCertificateChain
        }
        if len == 1 {
            guard unusedBits == 0 else {
                throw CaliberTransportError.invalidCertificateChain
            }
        } else if unusedBits > 0 {
            let mask: UInt8 = UInt8((1 << Int(unusedBits)) - 1)
            guard (bytes[tlv.contentEnd - 1] & mask) == 0 else {
                throw CaliberTransportError.invalidCertificateChain
            }
        }
    }

    private static func validateMinimalNonNegativeDerInteger(bytes: [UInt8], tlv: Asn1Tlv) throws {
        let len = tlv.contentEnd - tlv.contentStart
        guard len >= 1 else {
            throw CaliberTransportError.invalidCertificateChain
        }
        let first = bytes[tlv.contentStart]
        // Must be non-negative (high bit 0).
        guard (first & 0x80) == 0 else {
            throw CaliberTransportError.invalidCertificateChain
        }
        // Leading 0x00 is only legal if followed by a byte with high bit 1.
        if len > 1 && first == 0x00 {
            guard (bytes[tlv.contentStart + 1] & 0x80) != 0 else {
                throw CaliberTransportError.invalidCertificateChain
            }
        }
    }

    private static func decodeBasicConstraintsIsCa(bytes: [UInt8], start: Int, limit: Int) throws -> Bool {
        var wrapper = Asn1DerReader(bytes: bytes, start: start, limit: limit)
        let bcSeq = try wrapper.expectTag(0x30)
        guard !wrapper.hasMore else {
            throw CaliberTransportError.invalidCertificateChain
        }
        var bcReader = wrapper.slice(of: bcSeq)
        guard bcReader.hasMore else {
            return false
        }
        let first = try bcReader.readTlv()
        guard first.tag == 0x01, (first.contentEnd - first.contentStart) == 1 else {
            // pathLenConstraint without cA=TRUE violates RFC 5280 §4.2.1.9.
            throw CaliberTransportError.invalidCertificateChain
        }
        let b = bytes[first.contentStart]
        guard b == 0x00 || b == 0xFF else {
            throw CaliberTransportError.invalidCertificateChain
        }
        let isCa = (b == 0xFF)
        if bcReader.hasMore {
            guard isCa else {
                throw CaliberTransportError.invalidCertificateChain
            }
            let pathLen = try bcReader.expectTag(0x02)
            try validateMinimalNonNegativeDerInteger(bytes: bytes, tlv: pathLen)
            guard !bcReader.hasMore else {
                throw CaliberTransportError.invalidCertificateChain
            }
        }
        return isCa
    }

    /// Pure-Swift RFC 6234 SHA-256 fallback used on Linux where CryptoKit is unavailable.
    private static func sha256PureSwift(_ message: [UInt8]) -> [UInt8] {
        let k: [UInt32] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ]
        var h0: UInt32 = 0x6a09e667
        var h1: UInt32 = 0xbb67ae85
        var h2: UInt32 = 0x3c6ef372
        var h3: UInt32 = 0xa54ff53a
        var h4: UInt32 = 0x510e527f
        var h5: UInt32 = 0x9b05688c
        var h6: UInt32 = 0x1f83d9ab
        var h7: UInt32 = 0x5be0cd19

        let bitLen = UInt64(message.count) &* 8
        var padded = message
        padded.append(0x80)
        while (padded.count % 64) != 56 {
            padded.append(0x00)
        }
        for shift in stride(from: 56, through: 0, by: -8) {
            padded.append(UInt8((bitLen >> shift) & 0xFF))
        }

        var w = [UInt32](repeating: 0, count: 64)
        for chunkStart in stride(from: 0, to: padded.count, by: 64) {
            for i in 0..<16 {
                let idx = chunkStart + i * 4
                w[i] = (UInt32(padded[idx]) << 24)
                    | (UInt32(padded[idx + 1]) << 16)
                    | (UInt32(padded[idx + 2]) << 8)
                    | UInt32(padded[idx + 3])
            }
            for i in 16..<64 {
                let s0 = rotateRight(w[i - 15], by: 7) ^ rotateRight(w[i - 15], by: 18) ^ (w[i - 15] >> 3)
                let s1 = rotateRight(w[i - 2], by: 17) ^ rotateRight(w[i - 2], by: 19) ^ (w[i - 2] >> 10)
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
                let bigS1 = rotateRight(e, by: 6) ^ rotateRight(e, by: 11) ^ rotateRight(e, by: 25)
                let ch = (e & f) ^ ((~e) & g)
                let temp1 = h &+ bigS1 &+ ch &+ k[i] &+ w[i]
                let bigS0 = rotateRight(a, by: 2) ^ rotateRight(a, by: 13) ^ rotateRight(a, by: 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = bigS0 &+ maj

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

        var digest = [UInt8](repeating: 0, count: 32)
        let words = [h0, h1, h2, h3, h4, h5, h6, h7]
        for i in 0..<8 {
            digest[i * 4] = UInt8((words[i] >> 24) & 0xFF)
            digest[i * 4 + 1] = UInt8((words[i] >> 16) & 0xFF)
            digest[i * 4 + 2] = UInt8((words[i] >> 8) & 0xFF)
            digest[i * 4 + 3] = UInt8(words[i] & 0xFF)
        }
        return digest
    }

    private static func rotateRight(_ value: UInt32, by count: UInt32) -> UInt32 {
        (value >> count) | (value << (32 - count))
    }

    /// Computes RFC 2104 HMAC-SHA256 lowercase hex for locked-build AUTH_HELLO transcripts.
    public static func hmacSha256Hex(key: Data, message: Data) -> String {
        #if canImport(CryptoKit)
        let symKey = SymmetricKey(data: key)
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: symKey)
        return bytesToLowerHex(Array(mac))
        #else
        let blockSize = 64
        var keyBytes = Array(key)
        if keyBytes.count > blockSize {
            keyBytes = sha256PureSwift(keyBytes)
        }
        if keyBytes.count < blockSize {
            keyBytes.append(contentsOf: [UInt8](repeating: 0, count: blockSize - keyBytes.count))
        }
        var oKeyPad = [UInt8](repeating: 0, count: blockSize)
        var iKeyPad = [UInt8](repeating: 0, count: blockSize)
        for i in 0..<blockSize {
            oKeyPad[i] = keyBytes[i] ^ 0x5C
            iKeyPad[i] = keyBytes[i] ^ 0x36
        }
        var inner = iKeyPad
        inner.append(contentsOf: message)
        let innerHash = sha256PureSwift(inner)
        var outer = oKeyPad
        outer.append(contentsOf: innerHash)
        return bytesToLowerHex(sha256PureSwift(outer))
        #endif
    }

    /// Computes locked-build `AUTH_HELLO` transcript HMAC matching `MtlsWebSocketServer`.
    public static func computeAuthHelloTranscriptHmacHex(
        installationSaltHex: String,
        idToken: String?,
        clientAndroidIdHash: String?,
        clientDeviceSealHash: String?,
        timestampMs: Int64,
        nonceHex: String,
        serverSpkiHex: String
    ) -> String? {
        guard let saltBytes = decodeHexBytes(installationSaltHex), !saltBytes.isEmpty else {
            return nil
        }
        let transcript = "AUTH_HELLO|"
            + (idToken ?? "") + "|"
            + (clientAndroidIdHash ?? "") + "|"
            + (clientDeviceSealHash ?? "") + "|"
            + "\(timestampMs)|"
            + nonceHex + "|"
            + serverSpkiHex.lowercased()
        return hmacSha256Hex(key: Data(saltBytes), message: Data(transcript.utf8))
    }

    private static func decodeHexBytes(_ hex: String) -> [UInt8]? {
        let trimmed = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, (trimmed.utf8.count & 1) == 0 else { return nil }
        var out = [UInt8]()
        out.reserveCapacity(trimmed.utf8.count / 2)
        let bytes = Array(trimmed.utf8)
        func nibble(_ b: UInt8) -> UInt8? {
            if b >= 0x30 && b <= 0x39 { return b - 0x30 }
            if b >= 0x61 && b <= 0x66 { return b - 0x61 + 10 }
            if b >= 0x41 && b <= 0x46 { return b - 0x41 + 10 }
            return nil
        }
        var i = 0
        while i < bytes.count {
            guard let hi = nibble(bytes[i]), let lo = nibble(bytes[i + 1]) else {
                return nil
            }
            out.append((hi << 4) | lo)
            i += 2
        }
        return out
    }
}

#if canImport(Security)
/// Keychain lookup for enrolled mTLS client identity strictly requiring AfterFirstUnlockThisDeviceOnly.
public enum CaliberKeychainClientIdentityStore {
    private static func applyNonInteractiveQueryOptions(_ query: inout [String: Any]) {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        #endif
    }

    public static func loadClientIdentity(label: String) -> SecIdentity? {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecAttrLabel as String: trimmed,
            kSecReturnRef as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        applyNonInteractiveQueryOptions(&query)
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let dict = result as? [String: Any] else {
            return nil
        }
        guard let rawRef = dict[kSecValueRef as String],
              CFGetTypeID(rawRef as CFTypeRef) == SecIdentityGetTypeID()
        else {
            return nil
        }
        let identity = (rawRef as! SecIdentity)
        let requiredAccessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
        if let accessible = dict[kSecAttrAccessible as String] as? String {
            return accessible == requiredAccessible ? identity : nil
        }
        // Apple Security framework frequently places kSecAttrAccessible on the underlying private key.
        var privateKey: SecKey?
        let keyStatus = SecIdentityCopyPrivateKey(identity, &privateKey)
        guard keyStatus == errSecSuccess, let privKey = privateKey else {
            return nil
        }
        var keyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: privKey,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        applyNonInteractiveQueryOptions(&keyQuery)
        var keyResult: CFTypeRef?
        let keyQueryStatus = SecItemCopyMatching(keyQuery as CFDictionary, &keyResult)
        guard keyQueryStatus == errSecSuccess,
              let keyDict = keyResult as? [String: Any],
              let keyAccessible = keyDict[kSecAttrAccessible as String] as? String,
              keyAccessible == requiredAccessible
        else {
            return nil
        }
        return identity
    }
}
#endif

/// Summary entry matching daemon `SessionSummary` JSON payload.
public struct CaliberWsSessionSummary: Codable, Sendable, Equatable, Identifiable {
    public var id: String { sessionId }
    public let sessionId: String
    public let title: String
    public let cwd: String
    public let cols: Int
    public let rows: Int
    public let backend: String
    public let alive: Bool
    public let exitCode: Int
    public let lastLine: String

    private enum CodingKeys: String, CodingKey {
        case sessionId
        case id
        case title
        case cwd
        case cols
        case rows
        case backend
        case alive
        case running
        case exitCode
        case lastLine
    }

    public init(
        sessionId: String,
        title: String = "",
        cwd: String = "",
        cols: Int = 80,
        rows: Int = 24,
        backend: String = "",
        alive: Bool = true,
        exitCode: Int = 0,
        lastLine: String = ""
    ) {
        self.sessionId = sessionId
        self.title = title
        self.cwd = cwd
        self.cols = cols
        self.rows = rows
        self.backend = backend
        self.alive = alive
        self.exitCode = exitCode
        self.lastLine = lastLine
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let primaryId = try c.decodeIfPresent(String.self, forKey: .sessionId)
        let fallbackId = try c.decodeIfPresent(String.self, forKey: .id)
        guard let resolvedId = (primaryId?.isEmpty == false ? primaryId : fallbackId),
              !resolvedId.isEmpty
        else {
            throw DecodingError.dataCorruptedError(
                forKey: .sessionId,
                in: c,
                debugDescription: "Missing sessionId/id"
            )
        }
        self.sessionId = resolvedId
        self.title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        self.cwd = try c.decodeIfPresent(String.self, forKey: .cwd) ?? ""
        self.cols = try c.decodeIfPresent(Int.self, forKey: .cols) ?? 80
        self.rows = try c.decodeIfPresent(Int.self, forKey: .rows) ?? 24
        self.backend = try c.decodeIfPresent(String.self, forKey: .backend) ?? ""
        let aliveFlag = try c.decodeIfPresent(Bool.self, forKey: .alive)
        let runningFlag = try c.decodeIfPresent(Bool.self, forKey: .running)
        self.alive = aliveFlag ?? runningFlag ?? false
        self.exitCode = try c.decodeIfPresent(Int.self, forKey: .exitCode) ?? 0
        self.lastLine = try c.decodeIfPresent(String.self, forKey: .lastLine) ?? ""
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(sessionId, forKey: .sessionId)
        try c.encode(title, forKey: .title)
        try c.encode(cwd, forKey: .cwd)
        try c.encode(cols, forKey: .cols)
        try c.encode(rows, forKey: .rows)
        try c.encode(backend, forKey: .backend)
        try c.encode(alive, forKey: .alive)
        try c.encode(exitCode, forKey: .exitCode)
        try c.encode(lastLine, forKey: .lastLine)
    }
}

/// Canonical WebSocket JSON envelope matching `io.shafthq.chaosterm.core.WsEnvelope`.
public struct CaliberWsEnvelope: Sendable, Equatable {
    public static let typeAuthHello = "AUTH_HELLO"
    public static let typeAuthOk = "AUTH_OK"
    public static let typeAuthError = "AUTH_ERROR"
    public static let typeAuthErr = "AUTH_ERR"
    public static let typeSessionList = "SESSION_LIST"
    public static let typeSessionStart = "SESSION_START"
    public static let typeSessionAttach = "SESSION_ATTACH"
    public static let typeSessionInput = "SESSION_INPUT"
    public static let typeSessionOutput = "SESSION_OUTPUT"
    public static let typeSessionResize = "SESSION_RESIZE"
    public static let typeSessionSignal = "SESSION_SIGNAL"
    public static let typeSessionStop = "SESSION_STOP"
    public static let typeSessionDetach = "SESSION_DETACH"
    public static let typeSessionRename = "SESSION_RENAME"
    public static let typeSessionExited = "SESSION_EXITED"
    public static let typeUpdateHostSettings = "UPDATE_HOST_SETTINGS"
    public static let typeSetSudoPolicy = "SET_SUDO_POLICY"
    public static let typePing = "PING"
    public static let typePong = "PONG"
    public static let typeError = "ERROR"

    public let type: String
    public let requestId: String?
    public let idToken: String?
    public let deviceSeal: String?
    public let clientDeviceSealHash: String?
    public let timestampMs: Int64?
    public let nonceHex: String?
    public let transcriptHmacHex: String?
    public let sessionId: String?
    public let createdSessionId: String?
    public let title: String?
    public let cwd: String?
    public let cols: Int?
    public let rows: Int?
    public let backend: String?
    public let signal: String?
    public let force: Bool?
    public let dataBase64: String?
    public let data: String?
    public let isReplay: Bool?
    public let replayComplete: Bool?
    public let exitCode: Int?
    public let sessions: [CaliberWsSessionSummary]
    public let code: String?
    public let message: String?
    public let sudoSupported: Bool?
    public let allowSudo: Bool?
    public let hostOsFamily: String?

    public init(
        type: String,
        requestId: String? = nil,
        idToken: String? = nil,
        deviceSeal: String? = nil,
        clientDeviceSealHash: String? = nil,
        timestampMs: Int64? = nil,
        nonceHex: String? = nil,
        transcriptHmacHex: String? = nil,
        sessionId: String? = nil,
        createdSessionId: String? = nil,
        title: String? = nil,
        cwd: String? = nil,
        cols: Int? = nil,
        rows: Int? = nil,
        backend: String? = nil,
        signal: String? = nil,
        force: Bool? = nil,
        dataBase64: String? = nil,
        data: String? = nil,
        isReplay: Bool? = nil,
        replayComplete: Bool? = nil,
        exitCode: Int? = nil,
        sessions: [CaliberWsSessionSummary] = [],
        code: String? = nil,
        message: String? = nil,
        sudoSupported: Bool? = nil,
        allowSudo: Bool? = nil,
        hostOsFamily: String? = nil
    ) {
        self.type = type
        self.requestId = requestId
        self.idToken = idToken
        self.deviceSeal = deviceSeal
        self.clientDeviceSealHash = clientDeviceSealHash
        self.timestampMs = timestampMs
        self.nonceHex = nonceHex
        self.transcriptHmacHex = transcriptHmacHex
        self.sessionId = sessionId
        self.createdSessionId = createdSessionId
        self.title = title
        self.cwd = cwd
        self.cols = cols
        self.rows = rows
        self.backend = backend
        self.signal = signal
        self.force = force
        self.dataBase64 = dataBase64
        self.data = data
        self.isReplay = isReplay
        self.replayComplete = replayComplete
        self.exitCode = exitCode
        self.sessions = sessions
        self.code = code
        self.message = message
        self.sudoSupported = sudoSupported
        self.allowSudo = allowSudo
        self.hostOsFamily = hostOsFamily
    }

    public func decodedOutputData() -> Data {
        if let b64 = dataBase64, !b64.isEmpty, let decoded = Data(base64Encoded: b64) {
            return decoded
        }
        if let text = data, !text.isEmpty {
            return Data(text.utf8)
        }
        return Data()
    }

    public static func authHello(
        requestId: String,
        idToken: String? = nil,
        deviceSeal: String? = nil,
        clientDeviceSealHash: String? = nil,
        timestampMs: Int64? = Int64(Date().timeIntervalSince1970 * 1000.0),
        nonceHex: String? = nil,
        transcriptHmacHex: String? = nil
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeAuthHello,
            requestId: requestId,
            idToken: idToken,
            deviceSeal: deviceSeal,
            clientDeviceSealHash: clientDeviceSealHash,
            timestampMs: timestampMs,
            nonceHex: nonceHex,
            transcriptHmacHex: transcriptHmacHex
        )
    }

    public static func sessionList(requestId: String) -> CaliberWsEnvelope {
        CaliberWsEnvelope(type: typeSessionList, requestId: requestId)
    }

    public static func sessionAttach(requestId: String, sessionId: String) -> CaliberWsEnvelope {
        CaliberWsEnvelope(type: typeSessionAttach, requestId: requestId, sessionId: sessionId)
    }

    public static func sessionInput(
        requestId: String,
        sessionId: String,
        rawBytes: Data
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeSessionInput,
            requestId: requestId,
            sessionId: sessionId,
            dataBase64: rawBytes.base64EncodedString()
        )
    }

    public static func sessionResize(
        requestId: String,
        sessionId: String,
        cols: Int,
        rows: Int,
        forceRedraw: Bool = false
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeSessionResize,
            requestId: requestId,
            sessionId: sessionId,
            cols: cols,
            rows: rows,
            force: forceRedraw ? true : nil
        )
    }

    public static func sessionSignal(
        requestId: String,
        sessionId: String,
        signal: String
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeSessionSignal,
            requestId: requestId,
            sessionId: sessionId,
            signal: signal
        )
    }

    public static func sessionRename(
        requestId: String,
        sessionId: String,
        title: String
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeSessionRename,
            requestId: requestId,
            sessionId: sessionId,
            title: title
        )
    }

    public static func sessionDetach(requestId: String, sessionId: String) -> CaliberWsEnvelope {
        CaliberWsEnvelope(type: typeSessionDetach, requestId: requestId, sessionId: sessionId)
    }

    public static func sessionStop(
        requestId: String,
        sessionId: String,
        force: Bool = false
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeSessionStop,
            requestId: requestId,
            sessionId: sessionId,
            force: force
        )
    }

    public static func updateHostSettings(
        requestId: String,
        allowSudo: Bool
    ) -> CaliberWsEnvelope {
        CaliberWsEnvelope(
            type: typeUpdateHostSettings,
            requestId: requestId,
            allowSudo: allowSudo
        )
    }

    public static func ping(requestId: String) -> CaliberWsEnvelope {
        CaliberWsEnvelope(type: typePing, requestId: requestId)
    }

    public static func pong(requestId: String) -> CaliberWsEnvelope {
        CaliberWsEnvelope(type: typePong, requestId: requestId)
    }
}

/// Zero-dependency RFC 8259 JSON encoder/decoder matching `WsEnvelopeCodec` with a 1 MiB DoS cap.
public enum CaliberWsEnvelopeCodec {
    public static let maxJsonBytes = 1024 * 1024
    private static let maxJsonDepth = 32

    private struct WireEnvelope: Codable {
        let type: String?
        let requestId: String?
        let idToken: String?
        let deviceSeal: String?
        let clientDeviceSealHash: String?
        let timestampMs: Int64?
        let nonceHex: String?
        let transcriptHmacHex: String?
        let sessionId: String?
        let createdSessionId: String?
        let title: String?
        let cwd: String?
        let cols: Int?
        let rows: Int?
        let backend: String?
        let signal: String?
        let force: Bool?
        let dataBase64: String?
        let data: String?
        let isReplay: Bool?
        let replayComplete: Bool?
        let exitCode: Int?
        let sessions: [CaliberWsSessionSummary]?
        let code: String?
        let message: String?
        let sudoSupported: Bool?
        let allowSudo: Bool?
        let hostOsFamily: String?
    }

    public static func encode(_ envelope: CaliberWsEnvelope) throws -> String {
        let includeSessions = !envelope.sessions.isEmpty
            || envelope.type == CaliberWsEnvelope.typeSessionList
            || envelope.type == CaliberWsEnvelope.typeAuthOk
        let wire = WireEnvelope(
            type: envelope.type,
            requestId: envelope.requestId,
            idToken: envelope.idToken,
            deviceSeal: envelope.deviceSeal,
            clientDeviceSealHash: envelope.clientDeviceSealHash,
            timestampMs: envelope.timestampMs,
            nonceHex: envelope.nonceHex,
            transcriptHmacHex: envelope.transcriptHmacHex,
            sessionId: envelope.sessionId,
            createdSessionId: envelope.createdSessionId,
            title: envelope.title,
            cwd: envelope.cwd,
            cols: envelope.cols,
            rows: envelope.rows,
            backend: envelope.backend,
            signal: envelope.signal,
            force: envelope.force,
            dataBase64: envelope.dataBase64,
            data: envelope.data,
            isReplay: envelope.isReplay,
            replayComplete: envelope.replayComplete,
            exitCode: envelope.exitCode,
            sessions: includeSessions ? envelope.sessions : nil,
            code: envelope.code,
            message: envelope.message,
            sudoSupported: envelope.sudoSupported,
            allowSudo: envelope.allowSudo,
            hostOsFamily: envelope.hostOsFamily
        )
        let encoder = JSONEncoder()
        let encoded = try encoder.encode(wire)
        guard encoded.count <= maxJsonBytes else {
            throw CaliberTransportError.frameTooLarge
        }
        guard let json = String(data: encoded, encoding: .utf8) else {
            throw CaliberTransportError.protocolError("Failed to encode envelope UTF-8")
        }
        return json
    }

    public static func decode(_ json: String) throws -> CaliberWsEnvelope {
        let rawBytes = Data(json.utf8)
        guard rawBytes.count <= maxJsonBytes else {
            throw CaliberTransportError.frameTooLarge
        }
        guard !rawBytes.isEmpty else {
            throw CaliberTransportError.protocolError("Empty envelope JSON")
        }
        try validateMaxDepth(rawBytes)
        let decoder = JSONDecoder()
        let wire: WireEnvelope
        do {
            wire = try decoder.decode(WireEnvelope.self, from: rawBytes)
        } catch {
            throw CaliberTransportError.protocolError("Malformed envelope JSON")
        }
        guard let envType = wire.type, !envType.isEmpty else {
            throw CaliberTransportError.protocolError("Missing envelope type")
        }
        return CaliberWsEnvelope(
            type: envType,
            requestId: wire.requestId,
            idToken: wire.idToken,
            deviceSeal: wire.deviceSeal,
            clientDeviceSealHash: wire.clientDeviceSealHash,
            timestampMs: wire.timestampMs,
            nonceHex: wire.nonceHex,
            transcriptHmacHex: wire.transcriptHmacHex,
            sessionId: wire.sessionId,
            createdSessionId: wire.createdSessionId,
            title: wire.title,
            cwd: wire.cwd,
            cols: wire.cols,
            rows: wire.rows,
            backend: wire.backend,
            signal: wire.signal,
            force: wire.force,
            dataBase64: wire.dataBase64,
            data: wire.data,
            isReplay: wire.isReplay,
            replayComplete: wire.replayComplete,
            exitCode: wire.exitCode,
            sessions: wire.sessions ?? [],
            code: wire.code,
            message: wire.message,
            sudoSupported: wire.sudoSupported,
            allowSudo: wire.allowSudo,
            hostOsFamily: wire.hostOsFamily
        )
    }

    private static func validateMaxDepth(_ data: Data) throws {
        var depth = 0
        var inString = false
        var escaped = false
        for b in data {
            if inString {
                if escaped {
                    escaped = false
                } else if b == 0x5C { // '\'
                    escaped = true
                } else if b == 0x22 { // '"'
                    inString = false
                }
                continue
            }
            if b == 0x22 {
                inString = true
            } else if b == 0x7B || b == 0x5B { // '{' or '['
                depth += 1
                if depth > maxJsonDepth {
                    throw CaliberTransportError.protocolError("Envelope JSON nesting too deep")
                }
            } else if b == 0x7D || b == 0x5D { // '}' or ']'
                depth = max(0, depth - 1)
            }
        }
    }
}

/// Maps soft-dock control key labels to exact PTY byte sequences.
public enum CaliberControlKeyEncoder {
    public static func wireBytes(for label: String) -> Data? {
        switch label.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() {
        case "ESC":
            return Data([0x1B])
        case "TAB":
            return Data([0x09])
        case "CTRL+C":
            return Data([0x03])
        case "UP":
            return Data([0x1B, 0x5B, 0x41])
        case "DOWN":
            return Data([0x1B, 0x5B, 0x42])
        case "LEFT":
            return Data([0x1B, 0x5B, 0x44])
        case "RIGHT":
            return Data([0x1B, 0x5B, 0x43])
        case "ENTER":
            return Data([0x0D])
        default:
            return nil
        }
    }
}

/// Zero-dependency RFC 6455 WebSocket upgrade and frame codec (FIN=1 masked client frames).
public enum CaliberRfc6455Codec {
    public static let wsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    public static let defaultWsPath = "/chaosterm/ws"
    public static let maxPayloadBytes = 1024 * 1024
    public static let maxHeaderBytes = 32_768

    public static let opcodeContinuation: UInt8 = 0x0
    public static let opcodeText: UInt8 = 0x1
    public static let opcodeBinary: UInt8 = 0x2
    public static let opcodeClose: UInt8 = 0x8
    public static let opcodePing: UInt8 = 0x9
    public static let opcodePong: UInt8 = 0xA

    public struct DecodedFrame: Sendable, Equatable {
        public let fin: Bool
        public let opcode: UInt8
        public let payload: Data

        public init(fin: Bool, opcode: UInt8, payload: Data) {
            self.fin = fin
            self.opcode = opcode
            self.payload = payload
        }
    }

    public static func generateWebSocketKey() -> String {
        var rng = SystemRandomNumberGenerator()
        var bytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            bytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        return Data(bytes).base64EncodedString()
    }

    public static func expectedAcceptHeader(for key: String) -> String {
        let digest = sha1(Array((key + wsGuid).utf8))
        return Data(digest).base64EncodedString()
    }

    public static func buildUpgradeRequest(
        host: String,
        port: Int,
        path: String,
        webSocketKey: String
    ) throws -> Data {
        guard !host.isEmpty,
              port >= 1,
              port <= 65_535,
              !webSocketKey.isEmpty,
              !containsHttpControlOrWhitespace(host),
              !containsHttpControlOrWhitespace(path),
              !containsHttpControlOrWhitespace(webSocketKey)
        else {
            throw CaliberTransportError.invalidEndpoint
        }
        let normalizedPath = path.hasPrefix("/") ? path : "/\(path)"
        let hostFormatted: String
        if host.contains(":") && !host.hasPrefix("[") {
            hostFormatted = "[\(host)]"
        } else {
            hostFormatted = host
        }
        let hostHeader = port == 443 ? hostFormatted : "\(hostFormatted):\(port)"
        let req = [
            "GET \(normalizedPath) HTTP/1.1",
            "Host: \(hostHeader)",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: \(webSocketKey)",
            "Sec-WebSocket-Version: 13",
            "",
            "",
        ].joined(separator: "\r\n")
        return Data(req.utf8)
    }

    private static func containsHttpControlOrWhitespace(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v <= 0x20 || (v >= 0x7F && v <= 0x9F) {
                return true
            }
        }
        return false
    }

    public static func validateUpgradeResponse(
        _ headerData: Data,
        expectedAccept: String
    ) throws {
        guard headerData.count <= maxHeaderBytes else {
            throw CaliberTransportError.handshakeFailed("Upgrade response header exceeds limit")
        }
        guard let text = String(data: headerData, encoding: .utf8) else {
            throw CaliberTransportError.handshakeFailed("Non-UTF8 upgrade response")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first, !statusLine.isEmpty else {
            throw CaliberTransportError.handshakeFailed("Empty upgrade response")
        }
        guard statusLine == "HTTP/1.1 101" || statusLine.hasPrefix("HTTP/1.1 101 ") else {
            throw CaliberTransportError.handshakeFailed("Unexpected HTTP upgrade status")
        }

        var upgradeValue: String?
        var connectionTokens: Set<String> = []
        var acceptValue: String?

        for line in lines.dropFirst() {
            if line.isEmpty { break }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            switch name {
            case "upgrade":
                upgradeValue = value.lowercased()
            case "connection":
                for tok in value.split(separator: ",") {
                    connectionTokens.insert(tok.trimmingCharacters(in: .whitespaces).lowercased())
                }
            case "sec-websocket-accept":
                acceptValue = value
            default:
                break
            }
        }

        guard upgradeValue == "websocket" else {
            throw CaliberTransportError.handshakeFailed("Missing Upgrade: websocket header")
        }
        guard connectionTokens.contains("upgrade") else {
            throw CaliberTransportError.handshakeFailed("Missing Connection: Upgrade header")
        }
        guard let actualAccept = acceptValue,
              constantTimeEqual(Array(actualAccept.utf8), Array(expectedAccept.utf8))
        else {
            throw CaliberTransportError.handshakeFailed("Invalid Sec-WebSocket-Accept header")
        }
    }

    public static func encodeClientFrame(
        opcode: UInt8,
        payload: Data,
        maskKey: [UInt8]? = nil
    ) throws -> Data {
        guard opcode <= 0x0F else {
            throw CaliberTransportError.protocolError("Invalid WebSocket opcode")
        }
        guard payload.count <= maxPayloadBytes else {
            throw CaliberTransportError.frameTooLarge
        }
        if (opcode & 0x08) != 0 && payload.count > 125 {
            throw CaliberTransportError.protocolError("Control frame payload exceeds 125 bytes")
        }

        let mask: [UInt8]
        if let provided = maskKey {
            guard provided.count == 4 else {
                throw CaliberTransportError.protocolError("Mask key must be 4 bytes")
            }
            mask = provided
        } else {
            var rng = SystemRandomNumberGenerator()
            mask = [
                UInt8.random(in: 0...255, using: &rng),
                UInt8.random(in: 0...255, using: &rng),
                UInt8.random(in: 0...255, using: &rng),
                UInt8.random(in: 0...255, using: &rng),
            ]
        }

        var frame = [UInt8]()
        frame.reserveCapacity(payload.count + 14)
        frame.append(0x80 | opcode) // FIN=1, RSV=0

        let len = payload.count
        if len <= 125 {
            frame.append(0x80 | UInt8(len))
        } else if len <= 0xFFFF {
            frame.append(0x80 | 126)
            frame.append(UInt8((len >> 8) & 0xFF))
            frame.append(UInt8(len & 0xFF))
        } else {
            frame.append(0x80 | 127)
            let len64 = UInt64(len)
            for shift in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((len64 >> shift) & 0xFF))
            }
        }

        frame.append(contentsOf: mask)
        var i = 0
        for b in payload {
            frame.append(b ^ mask[i & 3])
            i += 1
        }
        return Data(frame)
    }

    public static func decodeServerFrame(from buffer: inout Data) throws -> DecodedFrame? {
        let count = buffer.count
        guard count >= 2 else { return nil }
        let start = buffer.startIndex
        let b0 = buffer[start]
        let b1 = buffer[start + 1]

        guard (b0 & 0x70) == 0 else {
            throw CaliberTransportError.protocolError("Non-zero RSV bits in WebSocket frame")
        }
        let fin = (b0 & 0x80) != 0
        let opcode = b0 & 0x0F
        let masked = (b1 & 0x80) != 0
        // RFC 6455 §5.1: server-to-client frames MUST NOT be masked.
        guard !masked else {
            throw CaliberTransportError.protocolError("Masked server WebSocket frame rejected")
        }
        let len7 = Int(b1 & 0x7F)
        let isControl = (opcode & 0x08) != 0

        if isControl && !fin {
            throw CaliberTransportError.protocolError("Fragmented WebSocket control frame")
        }

        var cursor = 2
        let payloadLen: Int
        if len7 <= 125 {
            payloadLen = len7
        } else if len7 == 126 {
            guard count >= cursor + 2 else { return nil }
            let hi = Int(buffer[start + cursor])
            let lo = Int(buffer[start + cursor + 1])
            payloadLen = (hi << 8) | lo
            guard payloadLen >= 126 else {
                throw CaliberTransportError.protocolError("Non-minimal 16-bit WebSocket length")
            }
            cursor += 2
        } else {
            guard count >= cursor + 8 else { return nil }
            let first = buffer[start + cursor]
            guard (first & 0x80) == 0 else {
                throw CaliberTransportError.protocolError("Invalid 64-bit WebSocket length")
            }
            var len64: UInt64 = 0
            for i in 0..<8 {
                len64 = (len64 << 8) | UInt64(buffer[start + cursor + i])
            }
            guard len64 >= 65_536 else {
                throw CaliberTransportError.protocolError("Non-minimal 64-bit WebSocket length")
            }
            guard len64 <= UInt64(maxPayloadBytes) else {
                throw CaliberTransportError.frameTooLarge
            }
            payloadLen = Int(len64)
            cursor += 8
        }

        guard payloadLen <= maxPayloadBytes else {
            throw CaliberTransportError.frameTooLarge
        }
        if isControl && payloadLen > 125 {
            throw CaliberTransportError.protocolError("Control frame payload exceeds 125 bytes")
        }

        guard payloadLen <= count - cursor else {
            return nil
        }

        var payloadBytes = [UInt8]()
        payloadBytes.reserveCapacity(payloadLen)
        if payloadLen > 0 {
            let sliceStart = start + cursor
            let sliceEnd = sliceStart + payloadLen
            payloadBytes.append(contentsOf: buffer[sliceStart..<sliceEnd])
        }

        let consumed = cursor + payloadLen
        if consumed == count {
            buffer = Data()
        } else {
            buffer = Data(buffer[(start + consumed)...])
        }

        return DecodedFrame(fin: fin, opcode: opcode, payload: Data(payloadBytes))
    }

    private static func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }

    /// Pure-Swift RFC 3174 SHA-1 used strictly for RFC 6455 Sec-WebSocket-Accept derivation.
    internal static func sha1(_ message: [UInt8]) -> [UInt8] {
        var h0: UInt32 = 0x67452301
        var h1: UInt32 = 0xEFCDAB89
        var h2: UInt32 = 0x98BADCFE
        var h3: UInt32 = 0x10325476
        var h4: UInt32 = 0xC3D2E1F0

        let bitLen = UInt64(message.count) &* 8
        var padded = message
        padded.append(0x80)
        while (padded.count % 64) != 56 {
            padded.append(0x00)
        }
        for shift in stride(from: 56, through: 0, by: -8) {
            padded.append(UInt8((bitLen >> shift) & 0xFF))
        }

        var w = [UInt32](repeating: 0, count: 80)
        for chunkStart in stride(from: 0, to: padded.count, by: 64) {
            for i in 0..<16 {
                let idx = chunkStart + i * 4
                w[i] = (UInt32(padded[idx]) << 24)
                    | (UInt32(padded[idx + 1]) << 16)
                    | (UInt32(padded[idx + 2]) << 8)
                    | UInt32(padded[idx + 3])
            }
            for i in 16..<80 {
                w[i] = rotateLeft(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], by: 1)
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
                let temp = rotateLeft(a, by: 5) &+ f &+ e &+ k &+ w[i]
                e = d
                d = c
                c = rotateLeft(b, by: 30)
                b = a
                a = temp
            }

            h0 = h0 &+ a
            h1 = h1 &+ b
            h2 = h2 &+ c
            h3 = h3 &+ d
            h4 = h4 &+ e
        }

        var digest = [UInt8](repeating: 0, count: 20)
        let words = [h0, h1, h2, h3, h4]
        for i in 0..<5 {
            digest[i * 4] = UInt8((words[i] >> 24) & 0xFF)
            digest[i * 4 + 1] = UInt8((words[i] >> 16) & 0xFF)
            digest[i * 4 + 2] = UInt8((words[i] >> 8) & 0xFF)
            digest[i * 4 + 3] = UInt8(words[i] & 0xFF)
        }
        return digest
    }

    private static func rotateLeft(_ value: UInt32, by count: UInt32) -> UInt32 {
        (value << count) | (value >> (32 - count))
    }
}

/// Resolved WebSocket transport target for one failover attempt.
public struct CaliberTransportTarget: Sendable, Equatable {
    public let path: CaliberReconnectStateMachine.TransportPath
    public let host: String
    public let port: Int
    public let wsPath: String
    public let currentSpkiSha256Hex: String
    public let nextSpkiSha256Hex: String?
    public let clientIdentityLabel: String?

    public init(
        path: CaliberReconnectStateMachine.TransportPath,
        host: String,
        port: Int,
        wsPath: String = CaliberRfc6455Codec.defaultWsPath,
        currentSpkiSha256Hex: String,
        nextSpkiSha256Hex: String? = nil,
        clientIdentityLabel: String? = nil
    ) {
        self.path = path
        self.host = host
        self.port = port
        self.wsPath = wsPath
        self.currentSpkiSha256Hex = currentSpkiSha256Hex
        self.nextSpkiSha256Hex = nextSpkiSha256Hex
        self.clientIdentityLabel = clientIdentityLabel
    }

    public static func resolveTargets(
        for profile: CaliberPersistedHostProfile,
        preference: CaliberEndpointPreference? = nil
    ) -> [CaliberTransportTarget] {
        let effectivePreference = preference ?? profile.endpointPreference
        let order = CaliberReconnectStateMachine.failoverOrder(for: effectivePreference)
        let identityLabel = "io.shafthq.chaosterm.client.\(profile.hostId)"
        var targets: [CaliberTransportTarget] = []

        for path in order {
            switch path {
            case .lanMtls:
                let lanHost = profile.lanHost.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !lanHost.isEmpty,
                      !containsControlOrWhitespace(lanHost),
                      profile.lanPort >= 1,
                      profile.lanPort <= 65_535
                else {
                    continue
                }
                targets.append(
                    CaliberTransportTarget(
                        path: .lanMtls,
                        host: lanHost,
                        port: profile.lanPort,
                        wsPath: CaliberRfc6455Codec.defaultWsPath,
                        currentSpkiSha256Hex: profile.currentSpkiSha256Hex,
                        nextSpkiSha256Hex: profile.nextSpkiSha256Hex,
                        clientIdentityLabel: identityLabel
                    )
                )
            case .internetWssE2ee:
                guard let raw = profile.internetEndpoint?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !raw.isEmpty,
                      !containsControlOrWhitespace(raw),
                      let components = URLComponents(string: raw),
                      components.scheme?.lowercased() == "wss",
                      components.user == nil,
                      components.password == nil,
                      components.fragment == nil,
                      let host = components.host?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !host.isEmpty,
                      !containsControlOrWhitespace(host)
                else {
                    continue
                }
                let port: Int
                if let explicitPort = components.port {
                    guard explicitPort >= 1, explicitPort <= 65_535 else {
                        continue
                    }
                    port = explicitPort
                } else {
                    port = 443
                }
                let rawPath = components.path
                let encodedPath = components.percentEncodedPath
                guard !containsControlOrWhitespace(rawPath),
                      !containsControlOrWhitespace(encodedPath)
                else {
                    continue
                }
                let wsPath = encodedPath.isEmpty ? CaliberRfc6455Codec.defaultWsPath : encodedPath
                targets.append(
                    CaliberTransportTarget(
                        path: .internetWssE2ee,
                        host: host,
                        port: port,
                        wsPath: wsPath,
                        currentSpkiSha256Hex: profile.currentSpkiSha256Hex,
                        nextSpkiSha256Hex: profile.nextSpkiSha256Hex,
                        clientIdentityLabel: identityLabel
                    )
                )
            case .rendezvousBeacon:
                continue
            }
        }
        return targets
    }

    private static func containsControlOrWhitespace(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v <= 0x20 || (v >= 0x7F && v <= 0x9F) {
                return true
            }
        }
        return false
    }
}

/// Abstract TLS 1.3 WebSocket channel enabling deterministic loopback tests across platforms.
public protocol CaliberWebSocketChannel: AnyObject, Sendable {
    var verifiedPeerSpkiSha256Hex: String? { get }
    func connect(target: CaliberTransportTarget) async throws
    func send(text: String) async throws
    func receive() async throws -> String?
    func close() async
}

public extension CaliberWebSocketChannel {
    var verifiedPeerSpkiSha256Hex: String? { nil }
}

#if canImport(Network) && canImport(Security)
/// Production Apple Network.framework TLS 1.3 + SPKI-pinned RFC 6455 WebSocket channel.
@available(iOS 15, macOS 12, *)
public final class CaliberNwTlsWebSocketChannel: CaliberWebSocketChannel, @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "io.shafthq.chaosterm.apple.ws-tls13")
    private let connectTimeoutSeconds: TimeInterval
    private var connection: NWConnection?
    private var pinVerificationError: CaliberTransportError?
    private var verifiedPeerSpkiHexStorage: String?
    private var receiveBuffer = Data()
    private var fragmentedOpcode: UInt8?
    private var fragmentedPayload = Data()
    private var isClosed = false

    public var verifiedPeerSpkiSha256Hex: String? {
        withLock { verifiedPeerSpkiHexStorage }
    }

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    public init(connectTimeoutSeconds: TimeInterval = 10.0) {
        self.connectTimeoutSeconds = connectTimeoutSeconds.isFinite
            ? min(max(connectTimeoutSeconds, 1.0), 300.0)
            : 10.0
    }

    public func connect(target: CaliberTransportTarget) async throws {
        let hostTrimmed = target.host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hostTrimmed.isEmpty,
              target.port >= 1,
              target.port <= 65_535,
              let nwPort = NWEndpoint.Port(rawValue: UInt16(target.port))
        else {
            throw CaliberTransportError.invalidEndpoint
        }
        let cleanHost: String
        if hostTrimmed.hasPrefix("[") && hostTrimmed.hasSuffix("]") && hostTrimmed.count > 2 {
            cleanHost = String(hostTrimmed.dropFirst().dropLast())
        } else {
            cleanHost = hostTrimmed
        }

        let tlsOptions = NWProtocolTLS.Options()
        let secOpts = tlsOptions.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(secOpts, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(secOpts, .TLSv13)

        let pinCurrent = target.currentSpkiSha256Hex
        let pinNext = target.nextSpkiSha256Hex
        sec_protocol_options_set_verify_block(
            secOpts,
            { [weak self] metadata, trust, complete in
                guard let self else {
                    complete(false)
                    return
                }
                let negotiated = sec_protocol_metadata_get_negotiated_tls_protocol_version(metadata)
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                switch CaliberSpkiPinVerifier.verifySecTrust(
                    secTrust,
                    tlsVersion: negotiated,
                    currentSpkiHex: pinCurrent,
                    nextSpkiHex: pinNext
                ) {
                case .success(let verifiedSpki):
                    self.recordVerifiedPeerSpki(verifiedSpki)
                    complete(true)
                case .failure(let err):
                    self.recordPinError(err)
                    complete(false)
                }
            },
            queue
        )

        if let label = target.clientIdentityLabel,
           let identity = CaliberKeychainClientIdentityStore.loadClientIdentity(label: label),
           let secIdentity = sec_identity_create(identity) {
            sec_protocol_options_set_local_identity(secOpts, secIdentity)
        }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = Int(ceil(connectTimeoutSeconds))
        tcpOptions.noDelay = true
        let parameters = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(cleanHost), port: nwPort)
        let conn = NWConnection(to: endpoint, using: parameters)

        withLock {
            self.connection = conn
            self.pinVerificationError = nil
            self.verifiedPeerSpkiHexStorage = nil
            self.receiveBuffer = Data()
            self.fragmentedOpcode = nil
            self.fragmentedPayload = Data()
            self.isClosed = false
        }

        let handshakeTimedOut = OnceFlag()
        let handshakeDeadline = DispatchWorkItem { [weak self] in
            guard handshakeTimedOut.tryAcquire() else { return }
            self?.recordPinError(.timeout)
            conn.cancel()
        }
        queue.asyncAfter(deadline: .now() + connectTimeoutSeconds, execute: handshakeDeadline)
        defer {
            _ = handshakeTimedOut.tryAcquire()
            handshakeDeadline.cancel()
        }

        do {
            try await awaitReady(connection: conn)

            let wsKey = CaliberRfc6455Codec.generateWebSocketKey()
            let expectedAccept = CaliberRfc6455Codec.expectedAcceptHeader(for: wsKey)
            let upgradeBytes = try CaliberRfc6455Codec.buildUpgradeRequest(
                host: cleanHost,
                port: target.port,
                path: target.wsPath,
                webSocketKey: wsKey
            )
            try await sendRaw(upgradeBytes, on: conn)

            let headerBytes = try await readHttpUpgradeHeaders(on: conn)
            try CaliberRfc6455Codec.validateUpgradeResponse(headerBytes, expectedAccept: expectedAccept)
            guard handshakeTimedOut.tryAcquire() else {
                throw CaliberTransportError.timeout
            }
        } catch {
            let timedOut = (currentPinError() == .timeout)
            await close()
            if timedOut {
                throw CaliberTransportError.timeout
            }
            throw error
        }
    }

    public func send(text: String) async throws {
        let conn = try requireActiveConnection()
        let frame = try CaliberRfc6455Codec.encodeClientFrame(
            opcode: CaliberRfc6455Codec.opcodeText,
            payload: Data(text.utf8)
        )
        try await sendRaw(frame, on: conn)
    }

    public func receive() async throws -> String? {
        let conn = try requireActiveConnection()
        while true {
            if let decoded = try decodeNextBufferedFrame() {
                if let text = try await handleDecodedFrame(decoded, on: conn) {
                    return text
                }
                if isChannelClosed() {
                    return nil
                }
                continue
            }
            guard let chunk = try await receiveRaw(on: conn), !chunk.isEmpty else {
                await close()
                return nil
            }
            withLock {
                receiveBuffer.append(chunk)
            }
        }
    }

    public func close() async {
        let conn: NWConnection? = withLock {
            if isClosed {
                return nil
            }
            isClosed = true
            let active = connection
            connection = nil
            receiveBuffer = Data()
            fragmentedOpcode = nil
            fragmentedPayload = Data()
            return active
        }

        if let conn {
            let closeFrame = try? CaliberRfc6455Codec.encodeClientFrame(
                opcode: CaliberRfc6455Codec.opcodeClose,
                payload: Data()
            )
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                queue.async {
                    if let closeFrame {
                        conn.send(content: closeFrame, completion: .idempotent)
                    }
                    conn.cancel()
                    cont.resume()
                }
            }
        }
    }

    private func recordPinError(_ err: CaliberTransportError) {
        withLock {
            if pinVerificationError == nil {
                pinVerificationError = err
            }
        }
    }

    private func recordVerifiedPeerSpki(_ spkiHex: String) {
        withLock {
            verifiedPeerSpkiHexStorage = spkiHex
        }
    }

    private func currentPinError() -> CaliberTransportError? {
        withLock { pinVerificationError }
    }

    private func isChannelClosed() -> Bool {
        withLock { isClosed }
    }

    private func requireActiveConnection() throws -> NWConnection {
        try withLock {
            guard !isClosed, let conn = connection else {
                throw CaliberTransportError.notConnected
            }
            return conn
        }
    }

    private func decodeNextBufferedFrame() throws -> CaliberRfc6455Codec.DecodedFrame? {
        try withLock {
            try CaliberRfc6455Codec.decodeServerFrame(from: &receiveBuffer)
        }
    }

    private func handleDecodedFrame(
        _ frame: CaliberRfc6455Codec.DecodedFrame,
        on conn: NWConnection
    ) async throws -> String? {
        switch frame.opcode {
        case CaliberRfc6455Codec.opcodePing:
            if let pong = try? CaliberRfc6455Codec.encodeClientFrame(
                opcode: CaliberRfc6455Codec.opcodePong,
                payload: frame.payload
            ) {
                try? await sendRaw(pong, on: conn)
            }
            return nil
        case CaliberRfc6455Codec.opcodePong:
            return nil
        case CaliberRfc6455Codec.opcodeClose:
            await close()
            return nil
        case CaliberRfc6455Codec.opcodeText, CaliberRfc6455Codec.opcodeBinary:
            return try withLock {
                if fragmentedOpcode != nil {
                    throw CaliberTransportError.protocolError("New data frame started before FIN")
                }
                if frame.fin {
                    guard let text = String(data: frame.payload, encoding: .utf8) else {
                        throw CaliberTransportError.protocolError("Invalid UTF-8 in WebSocket frame")
                    }
                    return text
                }
                fragmentedOpcode = frame.opcode
                fragmentedPayload = frame.payload
                return nil
            }
        case CaliberRfc6455Codec.opcodeContinuation:
            return try withLock {
                guard fragmentedOpcode != nil else {
                    throw CaliberTransportError.protocolError("Unexpected WebSocket continuation frame")
                }
                if fragmentedPayload.count + frame.payload.count > CaliberRfc6455Codec.maxPayloadBytes {
                    throw CaliberTransportError.frameTooLarge
                }
                fragmentedPayload.append(frame.payload)
                if frame.fin {
                    let complete = fragmentedPayload
                    fragmentedOpcode = nil
                    fragmentedPayload = Data()
                    guard let text = String(data: complete, encoding: .utf8) else {
                        throw CaliberTransportError.protocolError("Invalid UTF-8 in fragmented frame")
                    }
                    return text
                }
                return nil
            }
        default:
            throw CaliberTransportError.protocolError("Unsupported WebSocket opcode")
        }
    }

    private func awaitReady(connection conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = OnceFlag()
            let timeoutItem = DispatchWorkItem { [weak self] in
                guard once.tryAcquire() else { return }
                let pinErr = self?.currentPinError()
                conn.cancel()
                if let pinErr {
                    cont.resume(throwing: pinErr)
                } else {
                    cont.resume(throwing: CaliberTransportError.timeout)
                }
            }
            queue.asyncAfter(deadline: .now() + connectTimeoutSeconds, execute: timeoutItem)

            conn.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    guard once.tryAcquire() else { return }
                    timeoutItem.cancel()
                    conn.stateUpdateHandler = nil
                    cont.resume()
                case .waiting(let err):
                    if let pinErr = self?.currentPinError() {
                        guard once.tryAcquire() else { return }
                        timeoutItem.cancel()
                        conn.stateUpdateHandler = nil
                        conn.cancel()
                        cont.resume(throwing: pinErr)
                    } else if case .tls = err {
                        guard once.tryAcquire() else { return }
                        timeoutItem.cancel()
                        conn.stateUpdateHandler = nil
                        conn.cancel()
                        cont.resume(throwing: CaliberTransportError.tlsVersionDowngrade)
                    }
                case .failed(let err):
                    guard once.tryAcquire() else { return }
                    timeoutItem.cancel()
                    conn.stateUpdateHandler = nil
                    if let pinErr = self?.currentPinError() {
                        cont.resume(throwing: pinErr)
                    } else if case .tls = err {
                        cont.resume(throwing: CaliberTransportError.tlsVersionDowngrade)
                    } else {
                        cont.resume(throwing: CaliberTransportError.handshakeFailed("Connection failed"))
                    }
                case .cancelled:
                    guard once.tryAcquire() else { return }
                    timeoutItem.cancel()
                    conn.stateUpdateHandler = nil
                    if let pinErr = self?.currentPinError() {
                        cont.resume(throwing: pinErr)
                    } else {
                        cont.resume(throwing: CaliberTransportError.connectionClosed)
                    }
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
    }

    private func sendRaw(_ data: Data, on conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    cont.resume(throwing: CaliberTransportError.notConnected)
                    return
                }
                let canSend = self.withLock { !self.isClosed && self.connection === conn }
                guard canSend else {
                    cont.resume(throwing: CaliberTransportError.notConnected)
                    return
                }
                conn.send(content: data, completion: .contentProcessed { error in
                    if error != nil {
                        cont.resume(throwing: CaliberTransportError.handshakeFailed("Socket write failed"))
                    } else {
                        cont.resume()
                    }
                })
            }
        }
    }

    private func receiveRaw(on conn: NWConnection) async throws -> Data? {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    cont.resume(returning: nil)
                    return
                }
                let canReceive = self.withLock { !self.isClosed && self.connection === conn }
                guard canReceive else {
                    cont.resume(returning: nil)
                    return
                }
                conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, error in
                    if error != nil {
                        cont.resume(throwing: CaliberTransportError.handshakeFailed("Socket read failed"))
                    } else if let data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else {
                        cont.resume(returning: nil)
                    }
                }
            }
        }
    }

    private func readHttpUpgradeHeaders(on conn: NWConnection) async throws -> Data {
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])
        while true {
            let (header, currentSize): (Data?, Int) = withLock {
                if let range = receiveBuffer.range(of: delimiter) {
                    let h = Data(receiveBuffer[receiveBuffer.startIndex..<range.upperBound])
                    receiveBuffer = Data(receiveBuffer[range.upperBound...])
                    return (h, 0)
                }
                return (nil, receiveBuffer.count)
            }
            if let header {
                return header
            }
            if currentSize > CaliberRfc6455Codec.maxHeaderBytes {
                throw CaliberTransportError.handshakeFailed("Upgrade response header exceeds limit")
            }
            guard let chunk = try await receiveRaw(on: conn), !chunk.isEmpty else {
                throw CaliberTransportError.handshakeFailed("EOF before HTTP 101 upgrade headers")
            }
            withLock {
                receiveBuffer.append(chunk)
            }
        }
    }

    private final class OnceFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var acquired = false

        func tryAcquire() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if acquired { return false }
            acquired = true
            return true
        }
    }
}
#endif

/// Events emitted by `CaliberLiveTransportClient` to the SwiftUI shell or test observers.
public enum CaliberTransportEvent: Sendable, Equatable {
    case stateChanged(CaliberReconnectStateMachine.StateSnapshot)
    case sessionsUpdated(
        [CaliberWsSessionSummary],
        sudoSupported: Bool?,
        allowSudo: Bool?,
        hostOsFamily: String?
    )
    case outputReceived(sessionId: String, text: String, isReplay: Bool)
    case sessionExited(sessionId: String, exitCode: Int)
    case serverError(code: String, message: String)
}

/// Actor-isolated live transport client coordinating failover, SPKI-pinned TLS 1.3 WebSocket, and RPCs.
public actor CaliberLiveTransportClient {
    private let channelFactory: @Sendable () -> CaliberWebSocketChannel
    private let onEvent: @Sendable (CaliberTransportEvent) -> Void
    private let authTimeoutSeconds: TimeInterval
    private var reconnectMachine = CaliberReconnectStateMachine()
    private var sessions: [CaliberWsSessionSummary] = []
    private var activeChannel: CaliberWebSocketChannel?
    private var connectingChannel: CaliberWebSocketChannel?
    private var receiveTask: Task<Void, Never>?
    private var isAuthenticated = false
    private var requestCounter: Int64 = 0
    private var generation: UInt64 = 0

    private static func clampAuthTimeout(_ seconds: TimeInterval) -> TimeInterval {
        seconds.isFinite ? min(max(seconds, 0.2), 300.0) : 10.0
    }

    public init(
        channelFactory: @escaping @Sendable () -> CaliberWebSocketChannel,
        authTimeoutSeconds: TimeInterval = 10.0,
        onEvent: @escaping @Sendable (CaliberTransportEvent) -> Void = { _ in }
    ) {
        self.channelFactory = channelFactory
        self.authTimeoutSeconds = Self.clampAuthTimeout(authTimeoutSeconds)
        self.onEvent = onEvent
    }

    #if canImport(Network) && canImport(Security)
    @available(iOS 15, macOS 12, *)
    public init(
        authTimeoutSeconds: TimeInterval = 10.0,
        onEvent: @escaping @Sendable (CaliberTransportEvent) -> Void = { _ in }
    ) {
        self.channelFactory = { CaliberNwTlsWebSocketChannel() }
        self.authTimeoutSeconds = Self.clampAuthTimeout(authTimeoutSeconds)
        self.onEvent = onEvent
    }
    #endif

    public func currentSnapshot() -> CaliberReconnectStateMachine.StateSnapshot {
        reconnectMachine.snapshot
    }

    public func activeSessions() -> [CaliberWsSessionSummary] {
        sessions
    }

    public func connect(
        profile: CaliberPersistedHostProfile,
        preference: CaliberEndpointPreference? = nil,
        authIdToken: String? = nil,
        deviceSeal: String? = nil,
        clientDeviceSealHash: String? = nil,
        installationSaltHex: String? = nil
    ) async throws {
        await disconnect()
        generation &+= 1
        let currentGen = generation

        let effectivePreference = preference ?? profile.endpointPreference
        reconnectMachine = CaliberReconnectStateMachine(preference: effectivePreference)
        let targets = CaliberTransportTarget.resolveTargets(
            for: profile,
            preference: effectivePreference
        )
        guard !targets.isEmpty else {
            let snap = reconnectMachine.markOffline(errorCode: "PathUnavailable")
            onEvent(.stateChanged(snap))
            throw CaliberTransportError.invalidEndpoint
        }

        var lastError: CaliberTransportError?
        for target in targets {
            guard currentGen == generation else {
                throw CaliberTransportError.connectionClosed
            }
            let channel = channelFactory()
            connectingChannel = channel
            do {
                try await channel.connect(target: target)
                guard currentGen == generation else {
                    if connectingChannel === channel { connectingChannel = nil }
                    await channel.close()
                    throw CaliberTransportError.connectionClosed
                }
                let nonce = randomHex16Bytes()
                let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
                let verifiedServerSpki = channel.verifiedPeerSpkiSha256Hex ?? target.currentSpkiSha256Hex
                let transcriptHmac: String?
                if let saltHex = installationSaltHex, !saltHex.isEmpty {
                    transcriptHmac = CaliberSpkiPinVerifier.computeAuthHelloTranscriptHmacHex(
                        installationSaltHex: saltHex,
                        idToken: authIdToken,
                        clientAndroidIdHash: nil,
                        clientDeviceSealHash: clientDeviceSealHash,
                        timestampMs: nowMs,
                        nonceHex: nonce,
                        serverSpkiHex: verifiedServerSpki
                    )
                } else {
                    transcriptHmac = nil
                }
                let hello = CaliberWsEnvelope.authHello(
                    requestId: nextRequestId(prefix: "auth"),
                    idToken: authIdToken,
                    deviceSeal: deviceSeal,
                    clientDeviceSealHash: clientDeviceSealHash,
                    timestampMs: nowMs,
                    nonceHex: nonce,
                    transcriptHmacHex: transcriptHmac
                )
                try await channel.send(text: CaliberWsEnvelopeCodec.encode(hello))
                let authOk = try await awaitAuthResponse(on: channel, expectedGeneration: currentGen)

                guard currentGen == generation else {
                    if connectingChannel === channel { connectingChannel = nil }
                    await channel.close()
                    throw CaliberTransportError.connectionClosed
                }

                if connectingChannel === channel { connectingChannel = nil }
                activeChannel = channel
                isAuthenticated = true
                sessions = authOk.sessions
                let snap = reconnectMachine.markConnected(path: target.path)
                onEvent(
                    .sessionsUpdated(
                        authOk.sessions,
                        sudoSupported: authOk.sudoSupported,
                        allowSudo: authOk.allowSudo,
                        hostOsFamily: authOk.hostOsFamily
                    )
                )
                onEvent(.stateChanged(snap))
                receiveTask = Task { [weak self] in
                    await self?.runReceiveLoop(channel: channel, generation: currentGen)
                }
                return
            } catch let transportError as CaliberTransportError {
                if connectingChannel === channel { connectingChannel = nil }
                await channel.close()
                guard currentGen == generation else {
                    throw CaliberTransportError.connectionClosed
                }
                lastError = transportError
                switch transportError {
                case .tlsVersionDowngrade,
                     .pinMismatch,
                     .invalidCertificateChain,
                     .caCertificateRejected,
                     .authenticationFailed:
                    let snap = reconnectMachine.markOffline(errorCode: transportError.redactedErrorCode)
                    onEvent(.stateChanged(snap))
                    throw transportError
                default:
                    _ = reconnectMachine.recordFailure(errorCode: transportError.redactedErrorCode)
                    _ = reconnectMachine.advanceFailoverPath(errorCode: transportError.redactedErrorCode)
                    onEvent(.stateChanged(reconnectMachine.snapshot))
                }
            } catch {
                if connectingChannel === channel { connectingChannel = nil }
                await channel.close()
                guard currentGen == generation else {
                    throw CaliberTransportError.connectionClosed
                }
                let wrapped = CaliberTransportError.handshakeFailed("Handshake failed")
                lastError = wrapped
                _ = reconnectMachine.recordFailure(errorCode: wrapped.redactedErrorCode)
                _ = reconnectMachine.advanceFailoverPath(errorCode: wrapped.redactedErrorCode)
                onEvent(.stateChanged(reconnectMachine.snapshot))
            }
        }

        let finalError = lastError ?? .handshakeFailed("All transport targets failed")
        if case .offline = reconnectMachine.snapshot.state {
            // Already marked offline by advanceFailoverPath.
        } else {
            let snap = reconnectMachine.markOffline(errorCode: finalError.redactedErrorCode)
            onEvent(.stateChanged(snap))
        }
        throw finalError
    }

    public func disconnect() async {
        generation &+= 1
        let task = receiveTask
        receiveTask = nil
        let channel = activeChannel
        activeChannel = nil
        let inflight = connectingChannel
        connectingChannel = nil
        isAuthenticated = false
        task?.cancel()
        if let channel {
            await channel.close()
        }
        if let inflight, inflight !== channel {
            await inflight.close()
        }
    }

    public func sendCommandLine(_ command: String, sessionId: String) async throws {
        let env = CaliberWsEnvelope.sessionInput(
            requestId: nextRequestId(prefix: "in"),
            sessionId: sessionId,
            rawBytes: Data("\(command)\n".utf8)
        )
        try await sendAuthenticated(env)
    }

    public func sendControlKey(_ label: String, sessionId: String) async throws {
        guard let bytes = CaliberControlKeyEncoder.wireBytes(for: label) else {
            throw CaliberTransportError.protocolError("Unsupported control key: \(label)")
        }
        let env = CaliberWsEnvelope.sessionInput(
            requestId: nextRequestId(prefix: "key"),
            sessionId: sessionId,
            rawBytes: bytes
        )
        try await sendAuthenticated(env)
    }

    public func sendResize(
        sessionId: String,
        cols: Int,
        rows: Int,
        forceRedraw: Bool = false
    ) async throws {
        let clampedCols = min(
            max(cols, CaliberAppleSwiftTermContract.minTerminalCols),
            CaliberAppleSwiftTermContract.maxTerminalCols
        )
        let clampedRows = min(
            max(rows, CaliberAppleSwiftTermContract.minTerminalRows),
            CaliberAppleSwiftTermContract.maxTerminalRows
        )
        let env = CaliberWsEnvelope.sessionResize(
            requestId: nextRequestId(prefix: "rsz"),
            sessionId: sessionId,
            cols: clampedCols,
            rows: clampedRows,
            forceRedraw: forceRedraw
        )
        try await sendAuthenticated(env)
    }

    public func renameSession(sessionId: String, title: String) async throws {
        let env = CaliberWsEnvelope.sessionRename(
            requestId: nextRequestId(prefix: "ren"),
            sessionId: sessionId,
            title: title
        )
        try await sendAuthenticated(env)
    }

    public func detachSession(sessionId: String) async throws {
        let env = CaliberWsEnvelope.sessionDetach(
            requestId: nextRequestId(prefix: "det"),
            sessionId: sessionId
        )
        try await sendAuthenticated(env)
    }

    public func terminateSession(sessionId: String, force: Bool = false) async throws {
        let env = CaliberWsEnvelope.sessionStop(
            requestId: nextRequestId(prefix: "stop"),
            sessionId: sessionId,
            force: force
        )
        try await sendAuthenticated(env)
    }

    public func requestSessionList() async throws {
        let env = CaliberWsEnvelope.sessionList(requestId: nextRequestId(prefix: "ls"))
        try await sendAuthenticated(env)
    }

    public func sendSudoPolicy(allowSudo: Bool) async throws {
        let env = CaliberWsEnvelope.updateHostSettings(
            requestId: nextRequestId(prefix: "cfg"),
            allowSudo: allowSudo
        )
        try await sendAuthenticated(env)
    }

    public func handleNetworkPathChange(
        _ snapshot: CaliberNetworkPathSnapshot
    ) -> CaliberReconnectStateMachine.StateSnapshot {
        let updated = reconnectMachine.handleNetworkPathChange(snapshot)
        onEvent(.stateChanged(updated))
        return updated
    }

    public func handleScenePhaseChange(
        _ phase: CaliberScenePhaseKind
    ) -> CaliberReconnectStateMachine.StateSnapshot {
        let updated = reconnectMachine.handleScenePhaseChange(phase)
        onEvent(.stateChanged(updated))
        return updated
    }

    private func sendAuthenticated(_ envelope: CaliberWsEnvelope) async throws {
        guard isAuthenticated, let channel = activeChannel else {
            throw CaliberTransportError.notConnected
        }
        let encoded = try CaliberWsEnvelopeCodec.encode(envelope)
        try await channel.send(text: encoded)
    }

    private final class AuthTimeoutFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var expired = false

        func markExpired() {
            lock.lock()
            expired = true
            lock.unlock()
        }

        var isExpired: Bool {
            lock.lock()
            defer { lock.unlock() }
            return expired
        }
    }

    private func awaitAuthResponse(
        on channel: CaliberWebSocketChannel,
        expectedGeneration: UInt64
    ) async throws -> CaliberWsEnvelope {
        let timeoutFlag = AuthTimeoutFlag()
        let timeoutNs = UInt64(authTimeoutSeconds * 1_000_000_000.0)
        let watchdog = Task {
            try? await Task.sleep(nanoseconds: timeoutNs)
            guard !Task.isCancelled else { return }
            timeoutFlag.markExpired()
            await channel.close()
        }
        defer { watchdog.cancel() }

        while true {
            guard expectedGeneration == generation else {
                throw CaliberTransportError.connectionClosed
            }
            let text: String?
            do {
                text = try await channel.receive()
            } catch {
                if timeoutFlag.isExpired {
                    throw CaliberTransportError.timeout
                }
                throw error
            }
            if timeoutFlag.isExpired {
                throw CaliberTransportError.timeout
            }
            guard let text else {
                throw CaliberTransportError.connectionClosed
            }
            guard expectedGeneration == generation else {
                throw CaliberTransportError.connectionClosed
            }
            let env = try CaliberWsEnvelopeCodec.decode(text)
            switch env.type {
            case CaliberWsEnvelope.typeAuthOk:
                return env
            case CaliberWsEnvelope.typeAuthError, CaliberWsEnvelope.typeAuthErr:
                let code = env.code ?? env.type
                let message = env.message ?? "Authentication failed"
                onEvent(.serverError(code: code, message: message))
                throw CaliberTransportError.authenticationFailed(code: code, message: message)
            case CaliberWsEnvelope.typeError:
                let code = env.code ?? "ERROR"
                let message = env.message ?? "Server error during auth"
                onEvent(.serverError(code: code, message: message))
                throw CaliberTransportError.authenticationFailed(code: code, message: message)
            case CaliberWsEnvelope.typePing:
                let pong = CaliberWsEnvelope.pong(requestId: env.requestId ?? nextRequestId(prefix: "pong"))
                if let encoded = try? CaliberWsEnvelopeCodec.encode(pong) {
                    try? await channel.send(text: encoded)
                }
            default:
                throw CaliberTransportError.protocolError("Unexpected frame before AUTH_OK: \(env.type)")
            }
        }
    }

    private func runReceiveLoop(channel: CaliberWebSocketChannel, generation runGen: UInt64) async {
        while !Task.isCancelled {
            do {
                guard let text = try await channel.receive() else {
                    break
                }
                guard runGen == generation else { return }
                let env = try CaliberWsEnvelopeCodec.decode(text)
                await handleInbound(env, on: channel)
            } catch {
                guard runGen == generation else { return }
                let code: String
                if let te = error as? CaliberTransportError {
                    code = te.redactedErrorCode
                } else {
                    code = "SocketClosed"
                }
                activeChannel = nil
                isAuthenticated = false
                let snap = reconnectMachine.recordFailure(errorCode: code)
                onEvent(.stateChanged(snap))
                return
            }
        }
        guard runGen == generation else { return }
        activeChannel = nil
        isAuthenticated = false
        let snap = reconnectMachine.recordFailure(errorCode: "SocketClosed")
        onEvent(.stateChanged(snap))
    }

    private func handleInbound(_ env: CaliberWsEnvelope, on channel: CaliberWebSocketChannel) async {
        switch env.type {
        case CaliberWsEnvelope.typeSessionOutput:
            let data = env.decodedOutputData()
            let text = String(decoding: data, as: UTF8.self)
            onEvent(
                .outputReceived(
                    sessionId: env.sessionId ?? "",
                    text: text,
                    isReplay: env.isReplay ?? false
                )
            )
        case CaliberWsEnvelope.typeSessionList:
            sessions = env.sessions
            onEvent(
                .sessionsUpdated(
                    env.sessions,
                    sudoSupported: env.sudoSupported,
                    allowSudo: env.allowSudo,
                    hostOsFamily: env.hostOsFamily
                )
            )
        case CaliberWsEnvelope.typeSessionExited:
            let sid = env.sessionId ?? ""
            let code = env.exitCode ?? 0
            if let idx = sessions.firstIndex(where: { $0.sessionId == sid }) {
                let old = sessions[idx]
                sessions[idx] = CaliberWsSessionSummary(
                    sessionId: old.sessionId,
                    title: old.title,
                    cwd: old.cwd,
                    cols: old.cols,
                    rows: old.rows,
                    backend: old.backend,
                    alive: false,
                    exitCode: code,
                    lastLine: old.lastLine
                )
            }
            onEvent(.sessionExited(sessionId: sid, exitCode: code))
        case CaliberWsEnvelope.typePing:
            let pong = CaliberWsEnvelope.pong(requestId: env.requestId ?? nextRequestId(prefix: "pong"))
            if let encoded = try? CaliberWsEnvelopeCodec.encode(pong) {
                try? await channel.send(text: encoded)
            }
        case CaliberWsEnvelope.typeError,
             CaliberWsEnvelope.typeAuthError,
             CaliberWsEnvelope.typeAuthErr:
            onEvent(.serverError(code: env.code ?? env.type, message: env.message ?? ""))
        default:
            break
        }
    }

    private func nextRequestId(prefix: String) -> String {
        requestCounter &+= 1
        return "\(prefix)-\(requestCounter)"
    }

    private func randomHex16Bytes() -> String {
        var rng = SystemRandomNumberGenerator()
        var bytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            bytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        return CaliberSpkiPinVerifier.bytesToLowerHex(bytes)
    }
}
