import Foundation

/// Attestation endpoints (`attestation/v1/challenge`, `attestation/v1/register`); paths come from `DeviceKeyConfig`.
internal protocol DeviceKeyApi: Sendable {
    func challenge(path: String, appId: String) async throws -> ChallengeResponse
    func register(path: String, appId: String, request: RegisterRequest) async throws -> RegisterResponse
}

internal enum DeviceKeyPlatform {
    static let ios = "IOS"
}

/// `challenge` is used as-is: its UTF-8 string is sent back in `RegisterRequest.challenge`. Valid once.
internal struct ChallengeResponse: Decodable {
    let challenge: String?
    let expiresInSeconds: Int64?
    let serverTimeMs: Int64?
}

/// iOS register body, one of two shapes (nil fields are left out of the JSON):
/// - App Attest: `keyId` and `attestationInfo`, Apple's attestation object (over `SHA256(challenge)`); the
///   backend reads the device public key out of the attestation.
/// - Fallback where App Attest is unavailable (Simulator, older tvOS): `publicKey` of the Secure Enclave key.
internal struct RegisterRequest: Encodable {
    let platform: String
    let challenge: String
    let appVersion: String
    /// Base64 DER SubjectPublicKeyInfo of the Secure Enclave key (fallback only).
    var publicKey: String? = nil
    /// App Attest key id (`DCAppAttestService.generateKey()`).
    var keyId: String? = nil
    /// Base64 App Attest attestation object for `keyId`, over `SHA256(challenge)`. Sent as `attestationInfo`.
    var attestationInfo: String? = nil
}

internal struct RegisterResponse: Decodable {
    let keyId: String?
    let serverTimeMs: Int64?
}

/// Non-2xx body of the attestation endpoints.
internal struct ApiErrorResponse: Decodable {
    let message: String?
    let errorCode: String?
    let description: String?
}

/// The pinned session rejected the server certificate (`PinningSessionDelegate` cancelled the challenge).
internal struct PinValidationError: Error {
    let underlying: URLError
}

/// HTTP error from an attestation endpoint, with the parsed error body.
internal struct DeviceKeyHttpError: Error {
    let statusCode: Int
    let body: ApiErrorResponse?
}

internal final class DeviceKeyApiClient: DeviceKeyApi, @unchecked Sendable {

    private let baseUrl: String
    private let session: URLSession
    private let pinned: Bool

    /// `pinning` is nil only when pinning is turned off in the config (pre-prod or local testing).
    init(baseUrl: String, pinning: EventIoSslPinning?) {
        self.baseUrl = baseUrl.hasSuffix("/") ? baseUrl : baseUrl + "/"
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 30
        self.session = pinning?.makeURLSession(configuration: config) ?? URLSession(configuration: config)
        self.pinned = pinning != nil
    }

    /// On the pinned session nothing cancels a task except the pinning delegate, so `.cancelled` there means the
    /// certificate was rejected. Other errors, and any error without pinning, pass through unchanged.
    static func mapTransportError(_ error: Error, pinned: Bool) -> Error {
        if pinned, let urlError = error as? URLError, urlError.code == .cancelled {
            return PinValidationError(underlying: urlError)
        }
        return error
    }

    func challenge(path: String, appId: String) async throws -> ChallengeResponse {
        try await post(path: path, appId: appId, body: ["platform": DeviceKeyPlatform.ios])
    }

    func register(path: String, appId: String, request: RegisterRequest) async throws -> RegisterResponse {
        try await post(path: path, appId: appId, body: request)
    }

    private func post<B: Encodable, T: Decodable>(path: String, appId: String, body: B) async throws -> T {
        guard let url = URL(string: baseUrl + path) else { throw URLError(.badURL) }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(appId, forHTTPHeaderField: "appId")
        request.httpBody = try JSONEncoder().encode(body)
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.dataCompat(for: request)
        } catch {
            throw Self.mapTransportError(error, pinned: pinned)
        }
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(http.statusCode) else {
            throw DeviceKeyHttpError(statusCode: http.statusCode, body: try? JSONDecoder().decode(ApiErrorResponse.self, from: data))
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
