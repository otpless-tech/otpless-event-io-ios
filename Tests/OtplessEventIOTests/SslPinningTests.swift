import XCTest
import Security
@testable import OtplessEventIO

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

    private func manager(sequence fetcher: SequenceFetcher, requireManifest: Bool = true) throws -> SslPinManager {
        SslPinManager(host: host, manifestUrl: "https://cdn.invalid/envelope.json", vault: try vault(),
                      requireManifest: requireManifest, fetcher: fetcher,
                      defaults: UserDefaults(suiteName: "eventio-test-\(UUID().uuidString)")!)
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

    private func manager(_ fetch: SslEnvelopeResult = .networkError, vault: KeyVault? = nil,
                         requireManifest: Bool = true) throws -> SslPinManager {
        let defaults = UserDefaults(suiteName: "eventio-test-\(UUID().uuidString)")!
        return SslPinManager(host: host, manifestUrl: "https://cdn.invalid/envelope.json", vault: try vault ?? self.vault(),
                             requireManifest: requireManifest, fetcher: StubFetcher(result: fetch), defaults: defaults)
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

    func testWithoutRequireManifestNetworkFailureIsReadyOnBaselinePins() async throws {
        let m = try manager(.networkError, requireManifest: false)
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        XCTAssertEqual(m.currentPins(), [baselinePin])
        XCTAssertTrue(m.matches([baselinePin]))
        XCTAssertFalse(m.matches([manifestPinA]))
    }

    func testWithoutRequireManifestRejectedManifestIsReadyOnBaselinePins() async throws {
        let m = try manager(.success(try resource("wrong-signer-envelope.json")), requireManifest: false)
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        XCTAssertEqual(m.currentPins(), [baselinePin])
    }

    func testWithoutRequireManifestValidManifestStillAddsItsPins() async throws {
        let m = try manager(.success(try resource("valid-envelope.json")), requireManifest: false)
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        XCTAssertEqual(Set(m.currentPins()), [baselinePin, manifestPinA, manifestPinB])
    }

    func testWithoutRequireManifestNoBaselinePinsStillFailsClosed() async throws {
        let m = try manager(.networkError, vault: KeyVault(verifyAnchors: [], baselinePins: [:]), requireManifest: false)
        let ready = await m.awaitReady()
        XCTAssertFalse(ready)
    }

    func testCredentialRequiresManifestByDefault() {
        XCTAssertTrue(SslPinningCredential(manifestUrl: "", saltHex: "", verifyAnchorsHex: "", baselinePinsHex: "").requireManifest)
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

    func testFallbackPinFailureRefreshSucceedsAndRetries() async throws {
        let fetcher = SequenceFetcher([.networkError, .success(try resource("valid-envelope.json"))])
        let m = try manager(sequence: fetcher, requireManifest: false)
        let ready = await m.awaitReady()
        XCTAssertTrue(ready)
        XCTAssertEqual(m.currentPins(), [baselinePin])
        let action = await m.handlePinFailure()
        XCTAssertEqual(action, .RETRY_WITH_NEW_PINS)
        XCTAssertEqual(Set(m.currentPins()), [baselinePin, manifestPinA, manifestPinB])
        XCTAssertTrue(m.matches([manifestPinA]))
    }

    func testFallbackPinFailureRefreshFailsClosed() async throws {
        let fetcher = SequenceFetcher([.networkError, .httpError(503)])
        let m = try manager(sequence: fetcher, requireManifest: false)
        _ = await m.awaitReady()
        let action = await m.handlePinFailure()
        XCTAssertEqual(action, .FAIL_CLOSED)
        // The baseline pins stay in use, so later calls still go out pinned.
        XCTAssertTrue(m.isReady)
        XCTAssertEqual(m.currentPins(), [baselinePin])
    }

    func testFallbackPinFailureRefreshesOnlyOncePerSession() async throws {
        let fetcher = SequenceFetcher([.networkError, .success(try resource("valid-envelope.json"))])
        let m = try manager(sequence: fetcher, requireManifest: false)
        _ = await m.awaitReady()
        let first = await m.handlePinFailure()
        XCTAssertEqual(first, .RETRY_WITH_NEW_PINS)
        let second = await m.handlePinFailure()
        XCTAssertEqual(second, .FAIL_CLOSED)
        XCTAssertEqual(fetcher.fetchCount, 2)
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
