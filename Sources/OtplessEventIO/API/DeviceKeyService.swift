import Foundation
import Security

/// Per-install device key shared by the Auth and Intelligence SDKs, registered with the backend over SSL pinning
/// (challenge → register) and then used to sign requests. Two kinds, chosen at registration:
/// - App Attest (where supported), as in the OTPless headless SDK: register sends the App Attest `keyId` and
///   attestation object (as `attestationInfo`); each request carries that App Attest `keyId` in `X-OTPL-Key-Id` and an assertion over
///   `SHA256(canonical bytes)` (`IOS_APP_ATTEST`).
/// - Otherwise an EC P-256 key in the Secure Enclave: register sends its `publicKey`; requests carry an ECDSA
///   signature of the canonical bytes (`IOS_ECDSA`).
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
    private let appAttest: AppAttestProvider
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
    private var currentAppAttestKeyId: String?
    private var clockOffsetMs: Int64 = 0
    private let installMarkerKey: String

    init(
        config: DeviceKeyConfig,
        keyStore: DeviceKeyStore = SecureEnclaveKeyStore(),
        appAttest: AppAttestProvider = LiveAppAttestProvider(),
        pinningProvider: (() -> EventIoSslPinning?)? = nil,
        apiProvider: ((EventIoSslPinning?) -> DeviceKeyApi)? = nil,
        appVersion: @escaping () -> String = { Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "" },
        clock: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.config = config
        self.keyStore = keyStore
        self.appAttest = appAttest
        // Per app id and base URL, so keys registered against different environments never mix.
        let suffix = String(CanonicalRequest.sha256Hex(Data("\(config.appId)|\(config.baseUrl)".utf8)).prefix(16))
        self.storage = DeviceKeyStorage(suffix: suffix)
        self.tag = Self.tagPrefix + suffix
        self.installMarkerKey = "com.otpless.eventio.di_key_installed_" + suffix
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

    /// Signs `request` with the registered key and returns the `X-OTPL-*` headers to send with it, plus the scheme
    /// for `X-OTPL-Scheme`. Throws `DeviceKeyError` (`NOT_REGISTERED`, `SIGN_FAILED`). If Apple no longer has the
    /// App Attest key, the key is dropped so the next `register()` attests a new one.
    public func signRequest(_ request: SignableRequest) async throws -> SignatureHeaders {
        let (keyId, appAttestKeyId, offset) = currentState()
        guard let keyId = keyId else {
            throw DeviceKeyError(code: .NOT_REGISTERED, message: "register() has not succeeded")
        }
        do {
            let timestamp = clock() + offset
            let nonce = try Self.randomBytes(Self.nonceBytes).base64URLEncodedString()
            let canonical = CanonicalRequest.build(request, keyId: keyId, timestamp: timestamp, nonce: nonce)
            if let appAttestKeyId = appAttestKeyId {
                let assertion = try await appAttest.generateAssertion(keyId: appAttestKeyId, clientDataHash: CanonicalRequest.sha256(canonical))
                return SignatureHeaders(keyId: keyId, timestamp: timestamp, nonce: nonce,
                                        signature: assertion.base64EncodedString(), scheme: SignatureHeaders.schemeAppAttest)
            }
            let signature = try keyStore.sign(tag: tag, data: canonical).base64EncodedString()
            return SignatureHeaders(keyId: keyId, timestamp: timestamp, nonce: nonce, signature: signature, scheme: SignatureHeaders.schemeEcdsa)
        } catch {
            if let appAttestKeyId = appAttestKeyId, LiveAppAttestProvider.isInvalidKey(error) { invalidate(ifAppAttestKeyId: appAttestKeyId) }
            throw DeviceKeyError(code: .SIGN_FAILED, message: error.localizedDescription, underlying: error)
        }
    }

    /// The `appAttestInfo` object to put in a request body, the same shape the OTPless headless SDK sends:
    ///
    ///     { "status": "ok", "keyId": "<App Attest keyId>", "assertion": "<base64>", "challenge": "<challenge>" }
    ///
    /// `assertion` is an App Attest assertion over `SHA256(utf8(challenge))`. Never throws and waits at most
    /// `timeout` for Apple: when no assertion can be made the object is just `{ "status": reason }` with reason
    /// `unsupported`, `no_key`, `invalid_key`, `timeout`, `dcerror_N` or `error`, and the request goes out anyway.
    public func appAttestInfo(challenge: String, timeout: TimeInterval = 1.0) async -> [String: String] {
        guard appAttest.isSupported else { return ["status": "unsupported"] }
        guard let keyId = currentState().appAttestKeyId else { return ["status": "no_key"] }

        let appAttest = self.appAttest
        let clientDataHash = CanonicalRequest.sha256(Data(challenge.utf8))
        let timeoutNs = UInt64(max(0, timeout) * 1_000_000_000)
        // Whichever finishes first wins. Apple's call ignores task cancellation, so a task group (which waits for
        // every child) would always wait for it; here a late assertion is simply dropped.
        let result: Result<Data, Error>? = await withCheckedContinuation { continuation in
            let once = ResumeOnce(continuation)
            let assertion = Task {
                do { once.resume(.success(try await appAttest.generateAssertion(keyId: keyId, clientDataHash: clientDataHash))) }
                catch { once.resume(.failure(error)) }
            }
            Task {
                try? await Task.sleep(nanoseconds: timeoutNs)
                once.resume(nil)
                assertion.cancel()
            }
        }
        switch result {
        case .success(let assertion)?:
            return ["status": "ok", "keyId": keyId, "assertion": assertion.base64EncodedString(), "challenge": challenge]
        case .failure(let error)?:
            if LiveAppAttestProvider.isInvalidKey(error) {
                invalidate(ifAppAttestKeyId: keyId) // the key is gone on this device; the next register() attests a new one
                return ["status": "invalid_key"]
            }
            return ["status": LiveAppAttestProvider.reason(for: error)]
        case nil:
            return ["status": "timeout"]
        }
    }

    /// Drops the key; call when the backend answers KEY_UNKNOWN or KEY_REVOKED. The next `register()` re-handshakes.
    public func invalidate() {
        stateLock.lock(); defer { stateLock.unlock() }
        clearLocked()
    }

    /// Drops the key only if `appAttestKeyId` is still the current one. A signing call that started before a
    /// `register()` finished must not wipe the key that register just stored. While a register is in progress the
    /// current key is nil, so nothing is dropped then either.
    private func invalidate(ifAppAttestKeyId appAttestKeyId: String) {
        stateLock.lock(); defer { stateLock.unlock() }
        guard currentAppAttestKeyId == appAttestKeyId else { return }
        clearLocked()
    }

    /// Caller holds `stateLock`.
    private func clearLocked() {
        currentKeyId = nil
        currentAppAttestKeyId = nil
        clockOffsetMs = 0
        storage.clear()
        keyStore.delete(tag: tag)
    }

    // MARK: - Handshake

    private func registerLocked() async throws -> DeviceKeyInfo {
        if config.pinningEnabled && !config.baseUrl.lowercased().hasPrefix("https://") {
            // A plain http request has no TLS handshake, so the pin check would silently never run.
            throw DeviceKeyError(code: .INVALID_CONFIG, message: "Pinning requires an https base URL")
        }
        if config.pinningEnabled && (URL(string: config.baseUrl)?.host ?? "").isEmpty {
            // Without a host there is nothing to pin; never fall back to an unpinned handshake.
            throw DeviceKeyError(code: .INVALID_CONFIG, message: "Invalid base url for pinning: \(config.baseUrl)")
        }
        let storedKeyIdOrNil: String?
        do {
            storedKeyIdOrNil = try storage.loadKeyId()
        } catch {
            // Locked Keychain (e.g. launched in the background before the first unlock): not the same as "no key".
            // Registering now would replace a key that still exists, and its save would fail too.
            throw DeviceKeyError(code: .STORAGE_UNAVAILABLE, message: error.localizedDescription, underlying: error)
        }
        if let storedKeyId = storedKeyIdOrNil {
            let storedAppAttestKeyId = storage.appAttestKeyId
            // The Keychain survives an uninstall but App Attest keys don't: without this install's marker the
            // stored App Attest key is gone, so register again.
            let usable = storedAppAttestKeyId != nil ? UserDefaults.standard.bool(forKey: installMarkerKey) : keyStore.hasKey(tag: tag)
            if usable {
                setState(keyId: storedKeyId, appAttestKeyId: storedAppAttestKeyId, offset: storage.clockOffsetMs)
                return DeviceKeyInfo(keyId: storedKeyId, securityLevel: storage.securityLevel)
            }
        }
        storage.clear()
        setState(keyId: nil, appAttestKeyId: nil, offset: 0)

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

        var request = RegisterRequest(platform: DeviceKeyPlatform.ios, challenge: challenge, appVersion: appVersion())
        let (attestation, appAttestStatus) = await attestAppAttestKey(challenge: challenge)
        let localLevel: SecurityLevel
        if let attestation = attestation {
            request.keyId = attestation.keyId
            request.attestationInfo = attestation.attestationObject.base64EncodedString()
            localLevel = .APP_ATTEST
        } else {
            localLevel = try step(.KEY_GENERATION_FAILED) { try keyStore.generate(tag: tag) }
            request.publicKey = try step(.KEY_GENERATION_FAILED) { try keyStore.publicKeyDer(tag: tag) }.base64EncodedString()
        }

        let response = try await apiStep(.REGISTER_FAILED) {
            try await api.register(path: registerPath, appId: config.appId, request: request)
        }
        // As in the headless SDK, an App Attest key is identified by its own keyId (from `generateKey()`), which
        // signed requests send in `X-OTPL-Key-Id`. Only the Secure Enclave fallback uses the keyId the server returns.
        guard let newKeyId = attestation?.keyId ?? response.keyId.flatMap({ $0.isEmpty ? nil : $0 }) else {
            throw DeviceKeyError(code: .REGISTER_FAILED, message: "Missing keyId")
        }
        // The backend's level comes from its own verification, so it wins over the local reading.
        let securityLevel = response.securityLevel.flatMap(SecurityLevel.init(rawValue:)) ?? localLevel
        let offset = challengeOffset ?? response.serverTimeMs.map { $0 - clock() } ?? 0
        if attestation != nil {
            keyStore.delete(tag: tag) // no Secure Enclave key in this mode
            UserDefaults.standard.set(true, forKey: installMarkerKey)
        }
        // If the Keychain refuses the save the key still works in this process; the event records it.
        let persisted = storage.save(keyId: newKeyId, clockOffsetMs: offset, securityLevel: securityLevel, appAttestKeyId: attestation?.keyId)
        setState(keyId: newKeyId, appAttestKeyId: attestation?.keyId, offset: offset)
        track(Self.registerSuccessEvent, [
            "securityLevel": securityLevel.rawValue,
            "localSecurityLevel": localLevel.rawValue,
            "mode": attestation == nil ? "fallback" : "app_attest",
            "appAttest": appAttestStatus,
            "persisted": persisted
        ])
        return DeviceKeyInfo(keyId: newKeyId, securityLevel: securityLevel)
    }

    /// Generates and attests a new App Attest key over `SHA256(challenge)`. Returns nil with the reason
    /// (`unsupported`, `dcerror_N`, `error`) when App Attest can't be used; registration then falls back to the
    /// Secure Enclave key. The status (`ok` or the reason) goes in the register event.
    private func attestAppAttestKey(challenge: String) async -> (AppAttestation?, String) {
        guard appAttest.isSupported else { return (nil, "unsupported") }
        do {
            return (try await appAttest.attest(clientDataHash: CanonicalRequest.sha256(Data(challenge.utf8))), "ok")
        } catch {
            return (nil, LiveAppAttestProvider.reason(for: error))
        }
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

    private func currentState() -> (keyId: String?, appAttestKeyId: String?, offset: Int64) {
        stateLock.lock(); defer { stateLock.unlock() }
        return (currentKeyId, currentAppAttestKeyId, clockOffsetMs)
    }

    private func setState(keyId: String?, appAttestKeyId: String?, offset: Int64) {
        stateLock.lock(); defer { stateLock.unlock() }
        currentKeyId = keyId
        currentAppAttestKeyId = appAttestKeyId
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

/// Resumes a continuation once; later calls are ignored. Used to race work against a timeout.
private final class ResumeOnce<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?

    init(_ continuation: CheckedContinuation<T, Never>) { self.continuation = continuation }

    func resume(_ value: T) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}
