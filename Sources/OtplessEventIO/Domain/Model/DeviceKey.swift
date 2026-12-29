import Foundation

/// Where and how the device key is registered.
///
/// - Parameters:
///   - appId: OTPless app id, sent as the `appId` header.
///   - baseUrl: backend base URL for the attestation endpoints; its host is the one pinned.
///   - challengePath: challenge endpoint, relative to `baseUrl` (e.g. `attestation/v1/challenge`).
///   - registerPath: register endpoint, relative to `baseUrl` (e.g. `attestation/v1/register`).
///   - sslCredential: pinning material from the calling SDK's release.
///   - pinningEnabled: pins `baseUrl`'s host; requires https. Turn off only for pre-prod or local testing.
public struct DeviceKeyConfig: Hashable, Sendable {
    public let appId: String
    public let baseUrl: String
    public let challengePath: String
    public let registerPath: String
    public let sslCredential: SslPinningCredential
    public let pinningEnabled: Bool

    public init(
        appId: String,
        baseUrl: String,
        challengePath: String,
        registerPath: String,
        sslCredential: SslPinningCredential,
        pinningEnabled: Bool = false
    ) {
        self.appId = appId
        self.baseUrl = baseUrl
        self.challengePath = challengePath
        self.registerPath = registerPath
        self.sslCredential = sslCredential
        self.pinningEnabled = pinningEnabled
    }
}

public struct DeviceKeyInfo: Equatable, Sendable {
    public let keyId: String

    public init(keyId: String) {
        self.keyId = keyId
    }
}

/// A request to sign. `body` must be the exact bytes sent on the wire.
public struct SignableRequest: Sendable {
    public let method: String
    public let path: String
    public let body: Data
    public let otplessDeviceId: String?
    public let intent: String?
    public let authRequestId: String?

    public init(
        method: String,
        path: String,
        body: Data,
        otplessDeviceId: String? = nil,
        intent: String? = nil,
        authRequestId: String? = nil
    ) {
        self.method = method
        self.path = path
        self.body = body
        self.otplessDeviceId = otplessDeviceId
        self.intent = intent
        self.authRequestId = authRequestId
    }
}

internal extension SignableRequest {
    /// Canonical bytes the device key signs: nine fields joined by `\n`, UTF-8, in this order:
    /// method (uppercase), path, SHA-256 hex of the body bytes, keyId, OTPless device id, intent, authRequestId,
    /// server-corrected epoch millis, nonce. Missing optional fields are empty strings. Same as Android event-io.
    func buildCanonicalRequest(keyId: String, timestamp: Int64, nonce: String) -> Data {
        let fields = [
            method.uppercased(),
            path,
            Hashing.sha256Hex(body),
            keyId,
            otplessDeviceId ?? "",
            intent ?? "",
            authRequestId ?? "",
            String(timestamp),
            nonce
        ]
        return Data(fields.joined(separator: "\n").utf8)
    }
}

/// `signature` is a base64 App Attest assertion over `SHA256(canonical bytes)` (`scheme` `IOS_APP_ATTEST`). Send
/// `scheme` as the `X-OTPL-Scheme` header so the backend knows how to verify it.
public struct SignatureHeaders: Equatable, Sendable {
    public static let headerKeyId = "X-OTPL-Key-Id"
    public static let headerTimestamp = "X-OTPL-Ts"
    public static let headerNonce = "X-OTPL-Nonce"
    public static let headerSignature = "X-OTPL-Sig"
    public static let schemeAppAttest = "IOS_APP_ATTEST"

    public let keyId: String
    public let timestamp: Int64
    public let nonce: String
    public let signature: String
    public let scheme: String

    public init(keyId: String, timestamp: Int64, nonce: String, signature: String, scheme: String = SignatureHeaders.schemeAppAttest) {
        self.keyId = keyId
        self.timestamp = timestamp
        self.nonce = nonce
        self.signature = signature
        self.scheme = scheme
    }

    public func toDictionary() -> [String: String] {
        [
            Self.headerKeyId: keyId,
            Self.headerTimestamp: String(timestamp),
            Self.headerNonce: nonce,
            Self.headerSignature: signature
        ]
    }
}

/// Failure of `DeviceKeyService`; `code` says which step failed and `serverErrorCode` carries the backend
/// `errorCode` (e.g. P7403) when there is one. `underlying` is the original error (e.g. a `URLError`).
public struct DeviceKeyError: Error, LocalizedError, @unchecked Sendable {
    public enum Code: String, Sendable {
        case INVALID_CONFIG, NOT_REGISTERED, PINNING_NOT_READY, CHALLENGE_FAILED,
             INVALID_APP_ID, ATTESTATION_REJECTED, REGISTER_FAILED, SIGN_FAILED,
             /// App Attest isn't available: not an iOS device that supports it (Simulator, tvOS, macOS). No fallback key.
             UNSUPPORTED,
             /// Apple couldn't generate or attest the App Attest key (after retrying Apple server outages); the
             /// message carries the reason, e.g. `dcerror_N`, and `underlying` the `DCError`.
             APP_ATTEST_FAILED,
             /// The Keychain can't be read yet (e.g. before the first unlock after a reboot); retry later.
             STORAGE_UNAVAILABLE,
             /// The server certificate failed SSL validation for the pinned host (system trust, or no pin match after
             /// the session's one manifest refresh). `underlying` is the `URLError.cancelled` from the pinned session.
             PIN_VALIDATION_FAILED
    }

    public let code: Code
    public let message: String
    public let serverErrorCode: String?
    public let httpCode: Int?
    public let underlying: Error?

    public init(code: Code, message: String, serverErrorCode: String? = nil, httpCode: Int? = nil, underlying: Error? = nil) {
        self.code = code
        self.message = message
        self.serverErrorCode = serverErrorCode
        self.httpCode = httpCode
        self.underlying = underlying
    }

    public var errorDescription: String? { message }
}
