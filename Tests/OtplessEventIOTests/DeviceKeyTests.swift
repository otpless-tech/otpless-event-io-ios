import XCTest
import Security
@testable import OtplessEventIO

final class CanonicalRequestTests: XCTestCase {

    // SHA-256 of the two bytes "{}".
    private let emptyJsonHash = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

    func testBuildsNineNewlineSeparatedFieldsInOrder() {
        let request = SignableRequest(
            method: "post", path: "/watch/device-check", body: Data("{}".utf8),
            otplessDeviceId: "dev-1", intent: "LOGIN", authRequestId: "auth-9"
        )
        let canonical = String(data: CanonicalRequest.build(request, keyId: "key-1", timestamp: 1_700_000_000_123, nonce: "bm9uY2U"), encoding: .utf8)
        XCTAssertEqual(canonical, "POST\n/watch/device-check\n\(emptyJsonHash)\nkey-1\ndev-1\nLOGIN\nauth-9\n1700000000123\nbm9uY2U")
    }

    func testMissingOptionalFieldsAreEmptyStrings() {
        let request = SignableRequest(method: "GET", path: "/di/config", body: Data())
        let fields = String(data: CanonicalRequest.build(request, keyId: "k", timestamp: 1, nonce: "n"), encoding: .utf8)!
            .components(separatedBy: "\n")
        XCTAssertEqual(fields.count, 9)
        XCTAssertEqual(fields[2], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(Array(fields[4...6]), ["", "", ""])
    }

    func testSignatureHeadersMapToOtplHeaders() {
        let headers = SignatureHeaders(keyId: "k", timestamp: 42, nonce: "n", signature: "s").toDictionary()
        XCTAssertEqual(headers, ["X-OTPL-Key-Id": "k", "X-OTPL-Ts": "42", "X-OTPL-Nonce": "n", "X-OTPL-Sig": "s"])
    }
}

/// In-memory EC P-256 key, so the handshake can be tested without the Secure Enclave.
private final class MemoryKeyStore: DeviceKeyStore {
    var keys: [String: SecKey] = [:]
    func hasKey(tag: String) -> Bool { keys[tag] != nil }
    func generate(tag: String) throws {
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        keys[tag] = SecKeyCreateRandomKey(attributes as CFDictionary, nil)
    }
    func publicKeyDer(tag: String) throws -> Data {
        Data(SPKI.ecP256Header) + (SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(keys[tag]!)!, nil)! as Data)
    }
    func sign(tag: String, data: Data) throws -> Data {
        SecKeyCreateSignature(keys[tag]!, .ecdsaSignatureMessageX962SHA256, data as CFData, nil)! as Data
    }
    func delete(tag: String) { keys[tag] = nil }
}

private final class FakeDeviceKeyApi: DeviceKeyApi, @unchecked Sendable {
    var challengeErrors: [Error] = []
    var registerError: Error?
    var challengeCalls = 0
    var lastRegister: RegisterRequest?

    func challenge(path: String, appId: String) async throws -> ChallengeResponse {
        challengeCalls += 1
        if !challengeErrors.isEmpty { throw challengeErrors.removeFirst() }
        return ChallengeResponse(challenge: "c-\(challengeCalls)", expiresInSeconds: 60, serverTimeMs: 2_000)
    }

    func register(path: String, appId: String, request: RegisterRequest) async throws -> RegisterResponse {
        lastRegister = request
        if let registerError = registerError { throw registerError }
        return RegisterResponse(keyId: "key-1", serverTimeMs: 2_000)
    }
}

private final class StubAppAttest: AppAttestProvider, @unchecked Sendable {
    var isSupported: Bool
    var error: Error?
    var lastClientDataHash: Data?
    var assertionKeyId: String?
    var assertionClientDataHash: Data?
    var assertionError: Error?
    /// Makes `generateAssertion` take this long (ignoring cancellation, like Apple's call).
    var assertionDelayNs: UInt64 = 0
    var nextKeyId = "attest-key"

    init(isSupported: Bool = false, error: Error? = nil) {
        self.isSupported = isSupported
        self.error = error
    }

    func attest(clientDataHash: Data) async throws -> AppAttestation {
        lastClientDataHash = clientDataHash
        if let error = error { throw error }
        return AppAttestation(keyId: nextKeyId, attestationObject: Data([1, 2, 3]))
    }

    func generateAssertion(keyId: String, clientDataHash: Data) async throws -> Data {
        assertionKeyId = keyId
        assertionClientDataHash = clientDataHash
        if assertionDelayNs > 0 {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                DispatchQueue.global().asyncAfter(deadline: .now() + .nanoseconds(Int(assertionDelayNs))) { continuation.resume() }
            }
        }
        if let assertionError = assertionError { throw assertionError }
        return Data([9, 9])
    }
}

final class DeviceKeyServiceTests: XCTestCase {

    // App Attest is stubbed (unsupported by default): on a Mac the real service may be available.
    private func service(api: FakeDeviceKeyApi, keyStore: MemoryKeyStore = MemoryKeyStore(),
                         appAttest: AppAttestProvider = StubAppAttest()) -> DeviceKeyService {
        let config = DeviceKeyConfig(
            appId: "test-\(UUID().uuidString)", baseUrl: "https://signature.invalid/",
            challengePath: "attestation/v1/challenge", registerPath: "attestation/v1/register",
            sslCredential: SslPinningCredential(manifestUrl: "", saltHex: "", verifyAnchorsHex: "", baselinePinsHex: "")
        )
        return DeviceKeyService(config: config, keyStore: keyStore, appAttest: appAttest, pinningProvider: { nil }, apiProvider: { _ in api },
                                appVersion: { "1.0" }, clock: { 1_000 })
    }

    func testRegisterSendsPublicKeyAndSignsWithServerClock() async throws {
        let api = FakeDeviceKeyApi()
        let keyStore = MemoryKeyStore()
        let service = self.service(api: api, keyStore: keyStore)
        defer { service.invalidate() }

        let info = try await service.register()
        XCTAssertEqual(info, DeviceKeyInfo(keyId: "key-1"))
        XCTAssertEqual(api.lastRegister?.platform, "IOS")
        XCTAssertEqual(api.lastRegister?.challenge, "c-1")

        let request = SignableRequest(method: "GET", path: "/di/config", body: Data())
        let headers = try await service.signRequest(request)
        XCTAssertEqual(headers.keyId, "key-1")
        XCTAssertEqual(headers.timestamp, 2_000) // clock 1000 + server offset 1000

        // The signature verifies with the registered public key over the canonical bytes.
        let der = Data(base64Encoded: try XCTUnwrap(api.lastRegister?.publicKey))!
        let publicKey = try XCTUnwrap(SPKI.ecP256PublicKey(fromBase64Der: der.base64EncodedString()))
        let canonical = CanonicalRequest.build(request, keyId: "key-1", timestamp: headers.timestamp, nonce: headers.nonce)
        XCTAssertTrue(SecKeyVerifySignature(publicKey, .ecdsaSignatureMessageX962SHA256, canonical as CFData,
                                            Data(base64Encoded: headers.signature)! as CFData, nil))
    }

    func testAppAttestRegistersKeyIdWithoutPublicKeyAndSignsWithAssertions() async throws {
        let api = FakeDeviceKeyApi()
        let keyStore = MemoryKeyStore()
        let appAttest = StubAppAttest(isSupported: true)
        let service = self.service(api: api, keyStore: keyStore, appAttest: appAttest)
        defer { service.invalidate() }

        let info = try await service.register()
        XCTAssertEqual(info.keyId, "attest-key") // the App Attest keyId, not the server's "key-1"
        XCTAssertEqual(appAttest.lastClientDataHash, CanonicalRequest.sha256(Data("c-1".utf8)))
        // Same shape as the headless SDK: App Attest keyId + attestationInfo, no separate public key.
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(try XCTUnwrap(api.lastRegister))) as? [String: Any])
        XCTAssertEqual(Set(json.keys), ["platform", "challenge", "appVersion", "keyId", "attestationInfo"])
        XCTAssertEqual(json["keyId"] as? String, "attest-key")
        XCTAssertEqual(json["attestationInfo"] as? String, "AQID")
        XCTAssertTrue(keyStore.keys.isEmpty) // no Secure Enclave key in this mode

        // Requests carry the App Attest keyId and an assertion over SHA256(canonical bytes).
        let request = SignableRequest(method: "POST", path: "/di/config", body: Data("{}".utf8))
        let headers = try await service.signRequest(request)
        XCTAssertEqual(headers.keyId, "attest-key")
        XCTAssertEqual(headers.scheme, SignatureHeaders.schemeAppAttest)
        XCTAssertEqual(headers.signature, Data([9, 9]).base64EncodedString())
        XCTAssertEqual(appAttest.assertionKeyId, "attest-key")
        let canonical = CanonicalRequest.build(request, keyId: "attest-key", timestamp: headers.timestamp, nonce: headers.nonce)
        XCTAssertEqual(appAttest.assertionClientDataHash, CanonicalRequest.sha256(canonical))
    }

    func testAppAttestInfoMatchesHeadlessShape() async throws {
        let api = FakeDeviceKeyApi()
        let appAttest = StubAppAttest(isSupported: true)
        let service = self.service(api: api, appAttest: appAttest)
        defer { service.invalidate() }

        let beforeRegister = await service.appAttestInfo(challenge: "ch-1")
        XCTAssertEqual(beforeRegister, ["status": "no_key"])

        try await service.register()
        let info = await service.appAttestInfo(challenge: "ch-1")
        XCTAssertEqual(info, ["status": "ok", "keyId": "attest-key", "assertion": "CQk=", "challenge": "ch-1"])
        XCTAssertEqual(appAttest.assertionKeyId, "attest-key")
        XCTAssertEqual(appAttest.assertionClientDataHash, CanonicalRequest.sha256(Data("ch-1".utf8)))

        appAttest.assertionError = NSError(domain: "com.apple.devicecheck.error", code: 3) // DCError.invalidKey
        let invalid = await service.appAttestInfo(challenge: "ch-2")
        XCTAssertEqual(invalid, ["status": "invalid_key"])
        XCTAssertNil(service.keyId)
    }

    func testAppAttestInfoGivesUpAtTheTimeoutEvenIfAppleIgnoresCancellation() async throws {
        let appAttest = StubAppAttest(isSupported: true)
        let service = self.service(api: FakeDeviceKeyApi(), appAttest: appAttest)
        defer { service.invalidate() }
        try await service.register()

        appAttest.assertionDelayNs = 3_000_000_000
        let start = Date()
        let info = await service.appAttestInfo(challenge: "ch-1", timeout: 0.2)
        XCTAssertEqual(info, ["status": "timeout"])
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)

        let negative = await service.appAttestInfo(challenge: "ch-2", timeout: -1) // no crash
        XCTAssertEqual(negative, ["status": "timeout"])
    }

    func testStaleInvalidKeyErrorDoesNotDropANewerKey() async throws {
        let api = FakeDeviceKeyApi()
        let appAttest = StubAppAttest(isSupported: true)
        let service = self.service(api: api, appAttest: appAttest)
        defer { service.invalidate() }
        try await service.register()

        // A slow signing call with the current key, which then fails with invalidKey...
        appAttest.assertionDelayNs = 300_000_000
        appAttest.assertionError = NSError(domain: "com.apple.devicecheck.error", code: 3)
        let staleSign = Task { try? await service.signRequest(SignableRequest(method: "GET", path: "/", body: Data())) }
        // ...while the key is replaced meanwhile (invalidated and registered again under a new App Attest key).
        try await Task.sleep(nanoseconds: 50_000_000)
        service.invalidate()
        appAttest.nextKeyId = "attest-key-2"
        try await service.register()
        _ = await staleSign.value

        XCTAssertEqual(service.keyId, "attest-key-2") // the stale error didn't wipe the new key
    }

    func testAppAttestInfoIsUnsupportedWithoutAppAttest() async throws {
        let service = self.service(api: FakeDeviceKeyApi())
        defer { service.invalidate() }
        try await service.register()
        let info = await service.appAttestInfo(challenge: "ch-1")
        XCTAssertEqual(info, ["status": "unsupported"])
    }

    func testInvalidAppAttestKeyIsDroppedSoNextRegisterAttestsAgain() async throws {
        let api = FakeDeviceKeyApi()
        let appAttest = StubAppAttest(isSupported: true)
        let service = self.service(api: api, appAttest: appAttest)
        defer { service.invalidate() }

        try await service.register()
        appAttest.assertionError = NSError(domain: "com.apple.devicecheck.error", code: 3) // DCError.invalidKey
        do {
            _ = try await service.signRequest(SignableRequest(method: "GET", path: "/", body: Data()))
            XCTFail("expected failure")
        } catch let error as DeviceKeyError {
            XCTAssertEqual(error.code, .SIGN_FAILED)
        }
        XCTAssertNil(service.keyId)
        try await service.register()
        XCTAssertEqual(api.challengeCalls, 2)
    }

    func testWithoutAppAttestTheSecureEnclaveKeyIsRegisteredAndSignsWithEcdsa() async throws {
        for appAttest in [StubAppAttest(isSupported: false), StubAppAttest(isSupported: true, error: URLError(.timedOut))] {
            let api = FakeDeviceKeyApi()
            let service = self.service(api: api, appAttest: appAttest)
            defer { service.invalidate() }

            try await service.register() // fails open: registration still goes ahead
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(try XCTUnwrap(api.lastRegister))) as? [String: Any])
            XCTAssertNil(json["keyId"])
            XCTAssertNil(json["attestationInfo"])
            XCTAssertEqual(Set(json.keys), ["platform", "challenge", "publicKey", "appVersion"])
            let headers = try await service.signRequest(SignableRequest(method: "GET", path: "/", body: Data()))
            XCTAssertEqual(headers.scheme, SignatureHeaders.schemeEcdsa)
        }
    }

    func testPinningIsOffByDefaultAsOnAndroid() {
        let config = DeviceKeyConfig(appId: "a", baseUrl: "https://x.invalid/", challengePath: "c", registerPath: "r",
                                     sslCredential: SslPinningCredential(manifestUrl: "", saltHex: "", verifyAnchorsHex: "", baselinePinsHex: ""))
        XCTAssertFalse(config.pinningEnabled)
    }

    func testPinningWithABaseUrlWithoutHostFailsInsteadOfRegisteringUnpinned() async {
        let api = FakeDeviceKeyApi()
        let config = DeviceKeyConfig(appId: "test-\(UUID().uuidString)", baseUrl: "https://", challengePath: "c", registerPath: "r",
                                     sslCredential: SslPinningCredential(manifestUrl: "", saltHex: "", verifyAnchorsHex: "", baselinePinsHex: ""),
                                     pinningEnabled: true)
        let service = DeviceKeyService(config: config, keyStore: MemoryKeyStore(), appAttest: StubAppAttest(), pinningProvider: { nil },
                                       apiProvider: { _ in api }, appVersion: { "1.0" }, clock: { 1_000 })
        do {
            _ = try await service.register()
            XCTFail("expected INVALID_CONFIG")
        } catch let error as DeviceKeyError {
            XCTAssertEqual(error.code, .INVALID_CONFIG)
        } catch {
            XCTFail("unexpected \(error)")
        }
        XCTAssertNil(api.lastRegister)
    }

    func testSigningBeforeRegisterFails() {
        let service = self.service(api: FakeDeviceKeyApi())
        let expectation = expectation(description: "sign")
        Task {
            do {
                _ = try await service.signRequest(SignableRequest(method: "GET", path: "/", body: Data()))
            } catch {
                XCTAssertEqual((error as? DeviceKeyError)?.code, .NOT_REGISTERED)
                expectation.fulfill()
            }
        }
        wait(for: [expectation], timeout: 5)
    }

    func testConsumedChallengeIsRetriedAndRejectionMapsToCode() async throws {
        let api = FakeDeviceKeyApi()
        api.challengeErrors = [DeviceKeyHttpError(statusCode: 400, body: ApiErrorResponse(message: "used", errorCode: "P7402", description: nil))]
        api.registerError = DeviceKeyHttpError(statusCode: 403, body: ApiErrorResponse(message: "nope", errorCode: "P7403", description: nil))
        let service = self.service(api: api)
        defer { service.invalidate() }

        do {
            try await service.register()
            XCTFail("expected failure")
        } catch let error as DeviceKeyError {
            XCTAssertEqual(error.code, .ATTESTATION_REJECTED)
            XCTAssertEqual(error.serverErrorCode, "P7403")
            XCTAssertEqual(api.challengeCalls, 2)
        }
    }

    func testPinValidationFailureMapsToDedicatedError() async {
        let api = FakeDeviceKeyApi()
        api.challengeErrors = [PinValidationError(underlying: URLError(.cancelled))]
        do {
            try await service(api: api).register()
            XCTFail("expected failure")
        } catch {
            let keyError = error as? DeviceKeyError
            XCTAssertEqual(keyError?.code, .PIN_VALIDATION_FAILED)
            XCTAssertEqual((keyError?.underlying as? URLError)?.code, .cancelled)
            // Not retried: the pinning delegate already spent the session's one manifest refresh.
            XCTAssertEqual(api.challengeCalls, 1)
        }
    }

    func testCancelledOnPinnedSessionIsAPinFailure() {
        XCTAssertTrue(DeviceKeyApiClient.mapTransportError(URLError(.cancelled), pinned: true) is PinValidationError)
    }

    func testOtherTransportErrorsPassThrough() {
        let unpinned = DeviceKeyApiClient.mapTransportError(URLError(.cancelled), pinned: false)
        XCTAssertEqual((unpinned as? URLError)?.code, .cancelled)
        let offline = DeviceKeyApiClient.mapTransportError(URLError(.notConnectedToInternet), pinned: true)
        XCTAssertEqual((offline as? URLError)?.code, .notConnectedToInternet)
    }

    func testNetworkErrorKeepsUnderlyingURLError() async {
        let api = FakeDeviceKeyApi()
        api.challengeErrors = [URLError(.notConnectedToInternet)]
        do {
            try await service(api: api).register()
            XCTFail("expected failure")
        } catch {
            XCTAssertEqual(((error as? DeviceKeyError)?.underlying as? URLError)?.code, .notConnectedToInternet)
        }
    }
}
