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

final class SslPinningTests: XCTestCase {

    // The signed fixture envelopes (shared with Android event-io) carry pins for this host only.
    private let host = "sdk-secure.otpless.app"
    private let baselinePin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private let manifestPinA = "sha256/b2mWeUjyVXkq1yC+HbDRqYVGbEGez25AVTbgSTLrVLQ="
    private let manifestPinB = "sha256/fldtgGxZIjs1kaCJ3nfchVK7qDT/TMQWii/1DlifI1Q="
    private let saltHex = "9F3AC18D7E42B5601FE7248BD936A471"

    private struct StubFetcher: EnvelopeFetcher {
        let result: SslEnvelopeResult
        func fetch() async -> SslEnvelopeResult { result }
    }

    /// Returns `results` in order, then repeats the last one; counts fetches.
    private final class SequenceFetcher: EnvelopeFetcher, @unchecked Sendable {
        private let lock = NSLock()
        private var results: [SslEnvelopeResult]
        private(set) var fetchCount = 0
        init(_ results: [SslEnvelopeResult]) { self.results = results }
        func fetch() async -> SslEnvelopeResult {
            lock.lock(); defer { lock.unlock() }
            fetchCount += 1
            return results.count > 1 ? results.removeFirst() : results[0]
        }
    }

    private func manager(sequence fetcher: SequenceFetcher) throws -> SslPinManager {
        SslPinManager(host: host, manifestUrl: "https://cdn.invalid/envelope.json", vault: try vault(),
                      fetcher: fetcher, defaults: UserDefaults(suiteName: "eventio-test-\(UUID().uuidString)")!)
    }

    private func resource(_ name: String) throws -> String {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Resources/pinning"))
        return try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func vault(anchors: [String]? = nil) throws -> KeyVault {
        KeyVault(
            verifyAnchors: try anchors ?? [resource("valid-anchor-primary.pem.b64"), resource("valid-anchor-backup.pem.b64")],
            baselinePins: [host: [baselinePin]]
        )
    }

    private func manager(_ fetch: SslEnvelopeResult = .networkError, vault: KeyVault? = nil) throws -> SslPinManager {
        let defaults = UserDefaults(suiteName: "eventio-test-\(UUID().uuidString)")!
        return SslPinManager(host: host, manifestUrl: "https://cdn.invalid/envelope.json", vault: try vault ?? self.vault(),
                             fetcher: StubFetcher(result: fetch), defaults: defaults)
    }

    private func obfuscate(_ plain: String) -> String {
        KeyVaultDecoder.xor(Data(plain.utf8), salt: Data(hex: saltHex)!).map { String(format: "%02X", $0) }.joined()
    }

    func testValidEnvelopeVerifiesAgainstPrimaryAnchor() throws {
        let manifest = try manager().verify(resource("valid-envelope.json"))
        XCTAssertEqual(manifest?.pins[host], [manifestPinA, manifestPinB])
    }

    func testEnvelopeSignedByBackupKeyVerifies() throws {
        XCTAssertNotNil(try manager().verify(resource("valid-envelope-backup-signer.json")))
    }

    func testWrongSignerAndTamperedPayloadAreRejected() throws {
        let m = try manager()
        XCTAssertNil(m.verify(try resource("wrong-signer-envelope.json")))
        XCTAssertNil(m.verify(try resource("tampered-payload-envelope.json")))
        XCTAssertNil(m.verify("not json"))
    }

    func testRemoteManifestIsUnionedWithBaseline() async throws {
        let m = try manager(.success(try resource("valid-envelope.json")))
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        XCTAssertEqual(Set(m.currentPins()), [baselinePin, manifestPinA, manifestPinB])
        XCTAssertTrue(m.matches([manifestPinB]))
        XCTAssertFalse(m.matches(["sha256/other"]))
    }

    func testManifestWithoutHostKeepsBaselineAndIsReady() async throws {
        let other = "other.otpless.tech"
        let otherPin = "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        let defaults = UserDefaults(suiteName: "eventio-test-\(UUID().uuidString)")!
        let anchors = [try resource("valid-anchor-primary.pem.b64"), try resource("valid-anchor-backup.pem.b64")]
        let m = SslPinManager(host: other, manifestUrl: "https://cdn.invalid/envelope.json",
                              vault: KeyVault(verifyAnchors: anchors, baselinePins: [other: [otherPin]]),
                              fetcher: StubFetcher(result: .success(try resource("valid-envelope.json"))), defaults: defaults)
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        XCTAssertEqual(m.currentPins(), [otherPin])
        XCTAssertTrue(m.matches([otherPin]))
        // The manifest's pins for another host are never used here.
        XCTAssertFalse(m.matches([manifestPinA]))
    }

    func testNetworkFailureKeepsBaselineButIsNotReady() async throws {
        let m = try manager(.networkError)
        let ready = await m.awaitReady()
        XCTAssertFalse(ready)
        XCTAssertEqual(m.currentPins(), [baselinePin])
    }

    func testRetryAfterOfflineStartLoadsManifestOnceOnline() async throws {
        let fetcher = SequenceFetcher([.networkError, .success(try resource("valid-envelope.json"))])
        let m = try manager(sequence: fetcher)
        let firstReady = await m.awaitReady()
        XCTAssertFalse(firstReady)
        let retried = await m.retry()
        XCTAssertTrue(retried)
        XCTAssertTrue(m.isReady)
        XCTAssertEqual(Set(m.currentPins()), [baselinePin, manifestPinA, manifestPinB])
        let afterRetry = await m.awaitReady() // awaits the retried load, not the first one
        XCTAssertTrue(afterRetry)
        XCTAssertEqual(fetcher.fetchCount, 2)
    }

    func testPinFailureRefreshThatNeverReachedServerDoesNotUseUpTheRefresh() async throws {
        let fetcher = SequenceFetcher([.networkError, .networkError, .success(try resource("valid-envelope.json"))])
        let m = try manager(sequence: fetcher)
        _ = await m.awaitReady()
        let offline = await m.handlePinFailure()
        XCTAssertEqual(offline, .FAIL_CLOSED)
        let online = await m.handlePinFailure()
        XCTAssertEqual(online, .RETRY_WITH_NEW_PINS)
        XCTAssertTrue(m.isReady)
        // That refresh reached the server, so it was the session's one refresh.
        let again = await m.handlePinFailure()
        XCTAssertEqual(again, .FAIL_CLOSED)
        XCTAssertEqual(fetcher.fetchCount, 3)
    }

    func testPinFailureRefreshThatReachedServerUsesUpTheRefresh() async throws {
        let fetcher = SequenceFetcher([.networkError, .httpError(503), .success(try resource("valid-envelope.json"))])
        let m = try manager(sequence: fetcher)
        _ = await m.awaitReady()
        let first = await m.handlePinFailure()
        XCTAssertEqual(first, .FAIL_CLOSED)
        let second = await m.handlePinFailure()
        XCTAssertEqual(second, .FAIL_CLOSED)
        XCTAssertEqual(fetcher.fetchCount, 2)
    }

    func testFailedPinRefreshKeepsPinningReady() async throws {
        let fetcher = SequenceFetcher([.success(try resource("valid-envelope.json")), .httpError(503)])
        let m = try manager(sequence: fetcher)
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        let action = await m.handlePinFailure()
        XCTAssertEqual(action, .FAIL_CLOSED)
        // The pins in use are still valid, so registration must not be blocked for the rest of the process.
        XCTAssertTrue(m.isReady)
        XCTAssertFalse(m.currentPins().isEmpty)
    }

    func testEmptyVaultFailsClosed() async throws {
        let m = try manager(.success(try resource("valid-envelope.json")), vault: KeyVault(verifyAnchors: [], baselinePins: [:]))
        let ready = await m.awaitReady()
        XCTAssertFalse(ready)
        XCTAssertFalse(m.matches([manifestPinA]))
    }

    func testVaultDecoderRoundTrip() throws {
        let anchors = [try resource("valid-anchor-primary.pem.b64"), try resource("valid-anchor-backup.pem.b64")]
        let credential = SslPinningCredential(
            manifestUrl: "https://cdn.invalid/envelope.json",
            saltHex: saltHex,
            verifyAnchorsHex: obfuscate(anchors.joined(separator: "\n") + "\n"),
            baselinePinsHex: obfuscate("\(host)\t\(baselinePin)\t\(manifestPinA)\n")
        )
        let vault = KeyVaultDecoder.decode(credential)
        XCTAssertEqual(vault.verifyAnchors, anchors)
        XCTAssertEqual(vault.baselinePins, [host: [baselinePin, manifestPinA]])
    }

    func testMalformedVaultDecodesEmpty() {
        let vault = KeyVaultDecoder.decode(SslPinningCredential(manifestUrl: "", saltHex: "zz", verifyAnchorsHex: "abc", baselinePinsHex: ""))
        XCTAssertTrue(vault.verifyAnchors.isEmpty)
        XCTAssertTrue(vault.baselinePins.isEmpty)
    }
}

/// In-memory EC P-256 key, so the handshake can be tested without the Secure Enclave.
private final class MemoryKeyStore: DeviceKeyStore {
    var keys: [String: SecKey] = [:]
    func hasKey(tag: String) -> Bool { keys[tag] != nil }
    func generate(tag: String) throws -> SecurityLevel {
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        keys[tag] = SecKeyCreateRandomKey(attributes as CFDictionary, nil)
        return .SOFTWARE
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
        return RegisterResponse(keyId: "key-1", serverTimeMs: 2_000, securityLevel: "LOW")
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
        XCTAssertEqual(info, DeviceKeyInfo(keyId: "key-1", securityLevel: .LOW))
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
