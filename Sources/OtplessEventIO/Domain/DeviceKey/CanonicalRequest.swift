import Foundation
import CommonCrypto

/// Canonical bytes the device key signs: nine fields joined by `\n`, UTF-8, in this order:
/// method (uppercase), path, SHA-256 hex of the body bytes, keyId, OTPless device id, intent, authRequestId,
/// server-corrected epoch millis, nonce. Missing optional fields are empty strings. Same as Android event-io.
internal enum CanonicalRequest {

    static func build(_ request: SignableRequest, keyId: String, timestamp: Int64, nonce: String) -> Data {
        let fields = [
            request.method.uppercased(),
            request.path,
            sha256Hex(request.body),
            keyId,
            request.otplessDeviceId ?? "",
            request.intent ?? "",
            request.authRequestId ?? "",
            String(timestamp),
            nonce
        ]
        return Data(fields.joined(separator: "\n").utf8)
    }

    static func sha256(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buffer in
            _ = CC_SHA256(buffer.baseAddress, CC_LONG(buffer.count), &digest)
        }
        return Data(digest)
    }

    static func sha256Hex(_ data: Data) -> String {
        sha256(data).map { String(format: "%02x", $0) }.joined()
    }
}

internal extension Data {
    /// URL-safe base64 without padding.
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }

    /// Decodes standard or URL-safe base64, with or without padding.
    init?(base64AnyEncoded string: String) {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let remainder = base64.count % 4
        if remainder != 0 { base64.append(String(repeating: "=", count: 4 - remainder)) }
        self.init(base64Encoded: base64)
    }

    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}
