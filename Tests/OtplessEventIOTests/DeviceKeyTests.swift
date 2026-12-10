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

    func testNetworkFailureKeepsBaselineButIsNotReady() async throws {
        let m = try manager(.networkError)
        let ready = await m.awaitReady()
        XCTAssertFalse(ready)
        XCTAssertEqual(m.currentPins(), [baselinePin])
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

final class DeviceKeyServiceTests: XCTestCase {

    private func service(api: FakeDeviceKeyApi, keyStore: MemoryKeyStore = MemoryKeyStore()) -> DeviceKeyService {
        let config = DeviceKeyConfig(
            appId: "test-\(UUID().uuidString)", baseUrl: "https://signature.invalid/",
            challengePath: "attestation/v1/challenge", registerPath: "attestation/v1/register",
            sslCredential: SslPinningCredential(manifestUrl: "", saltHex: "", verifyAnchorsHex: "", baselinePinsHex: "")
        )
        return DeviceKeyService(config: config, keyStore: keyStore, pinningProvider: { nil }, apiProvider: { _ in api },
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
        let headers = try service.signRequest(request)
        XCTAssertEqual(headers.keyId, "key-1")
        XCTAssertEqual(headers.timestamp, 2_000) // clock 1000 + server offset 1000

        // The signature verifies with the registered public key over the canonical bytes.
        let der = Data(base64Encoded: try XCTUnwrap(api.lastRegister?.publicKey))!
        let publicKey = try XCTUnwrap(SPKI.ecP256PublicKey(fromBase64Der: der.base64EncodedString()))
        let canonical = CanonicalRequest.build(request, keyId: "key-1", timestamp: headers.timestamp, nonce: headers.nonce)
        XCTAssertTrue(SecKeyVerifySignature(publicKey, .ecdsaSignatureMessageX962SHA256, canonical as CFData,
                                            Data(base64Encoded: headers.signature)! as CFData, nil))
    }

    func testSigningBeforeRegisterFails() {
        XCTAssertThrowsError(try service(api: FakeDeviceKeyApi()).signRequest(SignableRequest(method: "GET", path: "/", body: Data()))) {
            XCTAssertEqual(($0 as? DeviceKeyError)?.code, .NOT_REGISTERED)
        }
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
