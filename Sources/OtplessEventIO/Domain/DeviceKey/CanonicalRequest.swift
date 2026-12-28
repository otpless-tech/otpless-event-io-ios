import Foundation

/// Canonical bytes the device key signs: nine fields joined by `\n`, UTF-8, in this order:
/// method (uppercase), path, SHA-256 hex of the body bytes, keyId, OTPless device id, intent, authRequestId,
/// server-corrected epoch millis, nonce. Missing optional fields are empty strings. Same as Android event-io.
internal enum CanonicalRequest {

    static func build(_ request: SignableRequest, keyId: String, timestamp: Int64, nonce: String) -> Data {
        let fields = [
            request.method.uppercased(),
            request.path,
            Hashing.sha256Hex(request.body),
            keyId,
            request.otplessDeviceId ?? "",
            request.intent ?? "",
            request.authRequestId ?? "",
            String(timestamp),
            nonce
        ]
        return Data(fields.joined(separator: "\n").utf8)
    }
}
