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
    public let securityLevel: SecurityLevel

    public init(keyId: String, securityLevel: SecurityLevel) {
        self.keyId = keyId
        self.securityLevel = securityLevel
    }
}

/// Where the key lives, as verified by the backend. `LOW` = accepted without full proof.
/// `SECURE_ENCLAVE` is the local reading on iOS; the backend's value wins when it sends one.
public enum SecurityLevel: String, Sendable {
    case STRONGBOX, TEE, SOFTWARE, LOW, APP_ATTEST, SECURE_ENCLAVE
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

/// `signature` is a base64 ECDSA signature of the canonical bytes (`scheme` `IOS_ECDSA`, Secure Enclave key), or a
/// base64 App Attest assertion over `SHA256(canonical bytes)` (`scheme` `IOS_APP_ATTEST`). Send `scheme` as the
/// `X-OTPL-Scheme` header so the backend knows how to verify it.
public struct SignatureHeaders: Equatable, Sendable {
    public static let headerKeyId = "X-OTPL-Key-Id"
    public static let headerTimestamp = "X-OTPL-Ts"
    public static let headerNonce = "X-OTPL-Nonce"
    public static let headerSignature = "X-OTPL-Sig"
    public static let schemeEcdsa = "IOS_ECDSA"
    public static let schemeAppAttest = "IOS_APP_ATTEST"

    public let keyId: String
    public let timestamp: Int64
    public let nonce: String
    public let signature: String
    public let scheme: String

    public init(keyId: String, timestamp: Int64, nonce: String, signature: String, scheme: String = SignatureHeaders.schemeEcdsa) {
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
        case UNSUPPORTED, INVALID_CONFIG, NOT_REGISTERED, PINNING_NOT_READY, CHALLENGE_FAILED, KEY_GENERATION_FAILED,
             INVALID_APP_ID, ATTESTATION_REJECTED, REGISTER_FAILED, SIGN_FAILED,
             /// The Keychain can't be read yet (e.g. before the first unlock after a reboot); retry later.
             STORAGE_UNAVAILABLE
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
