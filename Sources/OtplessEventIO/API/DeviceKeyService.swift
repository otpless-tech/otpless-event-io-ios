import Foundation
import Security

/// Per-install device key shared by the Auth and Intelligence SDKs: an EC P-256 key in the Secure Enclave,
/// registered with the backend over SSL pinning (challenge → register), then used to sign requests.
/// iOS counterpart of Android event-io's `DeviceKeyService`.
///
/// One instance per app id and base URL (`instance(config:)`), so SDKs using the same app id share one key and
/// each environment keeps its own.
public final class DeviceKeyService: @unchecked Sendable {

    private static let instancesLock = NSLock()
    private static var instances: [String: DeviceKeyService] = [:]

    public static func instance(config: DeviceKeyConfig) -> DeviceKeyService {
        instancesLock.lock(); defer { instancesLock.unlock() }
        let key = "\(config.appId)|\(config.baseUrl)"
        if let existing = instances[key] { return existing }
        let service = DeviceKeyService(config: config)
        instances[key] = service
        return service
    }

    private static let tagPrefix = "com.otpless.eventio.di_key_"
    private static let nonceBytes = 16
    private static let maxAttempts = 3
    private static let retryBaseDelayMs: UInt64 = 1_000
    private static let registerSuccessEvent = "di_key_register_success"
    private static let registerFailureEvent = "di_key_register_failure"

    // Backend error codes
    private static let errorAppIdMissing = "70007"
    private static let errorAppIdUnknown = "70008"
    private static let errorChallengeStoreDown = "P7401"
    private static let errorChallengeInvalid = "P7402"
    private static let errorAttestationRejected = "P7403"

    private let config: DeviceKeyConfig
    private let keyStore: DeviceKeyStore
    private let storage: DeviceKeyStorage
    private let pinningProvider: () -> EventIoSslPinning?
    private let apiProvider: (EventIoSslPinning?) -> DeviceKeyApi
    private let appVersion: () -> String
    private let clock: () -> Int64
    private let tag: String
    private let challengePath: String
    private let registerPath: String
    private let registerLock = AsyncLock()
    private let stateLock = NSLock()
    private var currentKeyId: String?
    private var clockOffsetMs: Int64 = 0

    init(
        config: DeviceKeyConfig,
        keyStore: DeviceKeyStore = SecureEnclaveKeyStore(),
        pinningProvider: (() -> EventIoSslPinning?)? = nil,
        apiProvider: ((EventIoSslPinning?) -> DeviceKeyApi)? = nil,
        appVersion: @escaping () -> String = { Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "" },
        clock: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.config = config
        self.keyStore = keyStore
        // Per app id and base URL, so keys registered against different environments never mix.
        let suffix = String(CanonicalRequest.sha256Hex(Data("\(config.appId)|\(config.baseUrl)".utf8)).prefix(16))
        self.storage = DeviceKeyStorage(suffix: suffix)
        self.tag = Self.tagPrefix + suffix
        self.pinningProvider = pinningProvider ?? {
            config.pinningEnabled ? EventIoSslPinningFactory.instance(baseUrl: config.baseUrl, credential: config.sslCredential) : nil
        }
        self.apiProvider = apiProvider ?? { DeviceKeyApiClient(baseUrl: config.baseUrl, pinning: $0) }
        self.appVersion = appVersion
        self.clock = clock
        self.challengePath = config.challengePath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.registerPath = config.registerPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    /// Registered key id; nil until `register()` succeeds in this process.
    public var keyId: String? {
        stateLock.lock(); defer { stateLock.unlock() }
        return currentKeyId
    }

    /// Ensures the key is registered, running the handshake only when needed (first launch, after `invalidate()`,
    /// or when the key is gone). Safe to call repeatedly and concurrently; call it before signing.
    /// Throws `DeviceKeyError`.
    @discardableResult
    public func register() async throws -> DeviceKeyInfo {
        try await registerLock.withLock {
            do {
                return try await registerLocked()
            } catch let error as DeviceKeyError {
                trackFailure(error)
                throw error
            }
        }
    }

    /// Signs `request` with the registered key and returns the `X-OTPL-*` headers to send with it.
    /// Throws `DeviceKeyError` (`NOT_REGISTERED`, `SIGN_FAILED`).
    public func signRequest(_ request: SignableRequest) throws -> SignatureHeaders {
        stateLock.lock()
        let keyId = currentKeyId
        let offset = clockOffsetMs
        stateLock.unlock()
        guard let keyId = keyId else {
            throw DeviceKeyError(code: .NOT_REGISTERED, message: "register() has not succeeded")
        }
        do {
            let timestamp = clock() + offset
            let nonce = try Self.randomBytes(Self.nonceBytes).base64URLEncodedString()
            let canonical = CanonicalRequest.build(request, keyId: keyId, timestamp: timestamp, nonce: nonce)
            let signature = try keyStore.sign(tag: tag, data: canonical).base64EncodedString()
            return SignatureHeaders(keyId: keyId, timestamp: timestamp, nonce: nonce, signature: signature)
        } catch {
            throw DeviceKeyError(code: .SIGN_FAILED, message: error.localizedDescription, underlying: error)
        }
    }

    /// Drops the key; call when the backend answers KEY_UNKNOWN or KEY_REVOKED. The next `register()` re-handshakes.
    public func invalidate() {
        setState(keyId: nil, offset: 0)
        storage.clear()
        keyStore.delete(tag: tag)
    }

    // MARK: - Handshake

    private func registerLocked() async throws -> DeviceKeyInfo {
        if config.pinningEnabled && !config.baseUrl.lowercased().hasPrefix("https://") {
            // A plain http request has no TLS handshake, so the pin check would silently never run.
            throw DeviceKeyError(code: .INVALID_CONFIG, message: "Pinning requires an https base URL")
        }
        if let storedKeyId = storage.keyId, keyStore.hasKey(tag: tag) {
            setState(keyId: storedKeyId, offset: storage.clockOffsetMs)
            return DeviceKeyInfo(keyId: storedKeyId, securityLevel: storage.securityLevel)
        }
        storage.clear()
        setState(keyId: nil, offset: 0)

        let pinning = pinningProvider()
        if let pinning = pinning, !(await pinning.awaitReady()) {
            throw DeviceKeyError(code: .PINNING_NOT_READY, message: "SSL pinning is not ready")
        }
        let api = apiProvider(pinning)

        var attempt = 1
        while true {
            do {
                return try await attestAndRegister(api: api)
            } catch let error as DeviceKeyError {
                keyStore.delete(tag: tag)
                let retryable = error.serverErrorCode == Self.errorChallengeInvalid || error.serverErrorCode == Self.errorChallengeStoreDown
                if !retryable || attempt >= Self.maxAttempts { throw error }
                // P7402: the challenge was consumed or expired, retry at once with a new one.
                // P7401: challenge store unavailable, back off before retrying.
                if error.serverErrorCode == Self.errorChallengeStoreDown {
                    try? await Task.sleep(nanoseconds: (Self.retryBaseDelayMs << UInt64(attempt - 1)) * 1_000_000)
                }
                attempt += 1
            }
        }
    }

    private func attestAndRegister(api: DeviceKeyApi) async throws -> DeviceKeyInfo {
        let challengeResponse = try await apiStep(.CHALLENGE_FAILED) { try await api.challenge(path: challengePath, appId: config.appId) }
        guard let challenge = challengeResponse.challenge, !challenge.isEmpty else {
            throw DeviceKeyError(code: .CHALLENGE_FAILED, message: "Missing challenge")
        }
        let challengeOffset = challengeResponse.serverTimeMs.map { $0 - clock() }

        let localLevel = try step(.KEY_GENERATION_FAILED) { try keyStore.generate(tag: tag) }
        let publicKey = try step(.KEY_GENERATION_FAILED) { try keyStore.publicKeyDer(tag: tag) }
        let request = RegisterRequest(
            platform: DeviceKeyPlatform.ios,
            challenge: challenge,
            publicKey: publicKey.base64EncodedString(),
            appVersion: appVersion()
        )
        let response = try await apiStep(.REGISTER_FAILED) {
            try await api.register(path: registerPath, appId: config.appId, request: request)
        }
        guard let newKeyId = response.keyId, !newKeyId.isEmpty else {
            throw DeviceKeyError(code: .REGISTER_FAILED, message: "Missing keyId")
        }
        // The backend's level comes from its own verification, so it wins over the local reading.
        let securityLevel = response.securityLevel.flatMap(SecurityLevel.init(rawValue:)) ?? localLevel
        let offset = challengeOffset ?? response.serverTimeMs.map { $0 - clock() } ?? 0
        storage.save(keyId: newKeyId, clockOffsetMs: offset, securityLevel: securityLevel)
        setState(keyId: newKeyId, offset: offset)
        track(Self.registerSuccessEvent, [
            "securityLevel": securityLevel.rawValue,
            "localSecurityLevel": localLevel.rawValue,
            "mode": "fallback"
        ])
        return DeviceKeyInfo(keyId: newKeyId, securityLevel: securityLevel)
    }

    /// Maps backend error bodies (`{"message","errorCode","description"}`) to specific codes.
    private func apiStep<T>(_ code: DeviceKeyError.Code, _ block: () async throws -> T) async throws -> T {
        do {
            return try await block()
        } catch let error as DeviceKeyHttpError {
            let serverCode = error.body?.errorCode
            let mapped: DeviceKeyError.Code
            switch serverCode {
            case Self.errorAppIdMissing, Self.errorAppIdUnknown: mapped = .INVALID_APP_ID
            case Self.errorAttestationRejected: mapped = .ATTESTATION_REJECTED
            default: mapped = code
            }
            throw DeviceKeyError(
                code: mapped, message: error.body?.message ?? "HTTP \(error.statusCode)",
                serverErrorCode: serverCode, httpCode: error.statusCode, underlying: error
            )
        } catch let error as DeviceKeyError {
            throw error
        } catch {
            throw DeviceKeyError(code: code, message: error.localizedDescription, underlying: error)
        }
    }

    private func step<T>(_ code: DeviceKeyError.Code, _ block: () throws -> T) throws -> T {
        do {
            return try block()
        } catch let error as DeviceKeyError {
            throw error
        } catch {
            throw DeviceKeyError(code: code, message: error.localizedDescription, underlying: error)
        }
    }

    private func setState(keyId: String?, offset: Int64) {
        stateLock.lock(); defer { stateLock.unlock() }
        currentKeyId = keyId
        clockOffsetMs = offset
    }

    private func trackFailure(_ error: DeviceKeyError) {
        var data: [String: Any] = ["step": error.code.rawValue, "reason": error.message]
        if let serverErrorCode = error.serverErrorCode { data["serverErrorCode"] = serverErrorCode }
        track(Self.registerFailureEvent, data)
    }

    private func track(_ name: String, _ data: [String: Any]) {
        OtplessEventIO.push(OtplessTrackEvent(eventType: .SDK, action: .RESPONSE, eventName: name, data: data))
    }

    private static func randomBytes(_ count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
            throw KeyStoreError(message: "Random generation failed")
        }
        return Data(bytes)
    }
}
