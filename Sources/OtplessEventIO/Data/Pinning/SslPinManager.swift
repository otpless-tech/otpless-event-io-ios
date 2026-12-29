import Foundation
import Security

/// Outcome of one manifest fetch. Only `success` carries the raw envelope JSON.
internal enum SslEnvelopeResult {
    case success(String)
    case httpError(Int)
    case networkError
}

/// Fetches the raw manifest envelope; separated so tests can supply envelopes without network.
internal protocol EnvelopeFetcher: Sendable {
    func fetch() async -> SslEnvelopeResult
}

/// Manifest payload whose signature has already been verified against the vault anchors.
internal struct VerifiedManifest {
    let ver: Int
    let iat: Int64
    let exp: Int64
    let kid: String?
    let pins: [String: [String]]

    func isExpired(now: Int64 = Int64(Date().timeIntervalSince1970)) -> Bool { exp < now }
}

internal enum PinFailureAction: String { case RETRY_WITH_NEW_PINS, FAIL_CLOSED }

/// Coordinator for the signed, refreshable SSL pin envelope; port of Android event-io's EventIoSslPinManager.
///
/// - Bootstrap: cached envelope first (if it verifies, is not expired and is younger than
///   `refreshIntervalSeconds`); otherwise a remote fetch. Runs in the background; `awaitReady` waits for it.
/// - Verification: every envelope is checked against the vault anchors before its pins are trusted.
/// - Defense in depth: only pins listed for `host` are used, and manifest pins are always unioned with the
///   baseline, so a manifest can add trust but never remove it.
/// - Failure recovery: `handlePinFailure` refreshes once per session, then fails closed. A refresh that never reached
///   the server (no network) doesn't use up that one refresh.
/// - Retry: `retry` always runs the load again (e.g. called by the caller once back online), so a fresh install that
///   starts offline recovers in-process.
/// - Baseline fallback: with `requireManifest` off, a load that ends without a verified manifest still becomes ready,
///   pinned to the baseline pins alone (never with no pins).
internal final class SslPinManager: EventIoSslPinning, @unchecked Sendable {

    static let refreshIntervalSeconds: Int64 = 7 * 24 * 60 * 60
    static let manifestFetchTimeout: TimeInterval = 10

    private static let defaultsSuite = "eventio_ssl_pinning"
    private static let prefLastFetchAt = "eventio_pin_last_fetch_at"
    private static let prefManifestEnvelope = "eventio_pin_manifest_envelope"

    let host: String
    private let vault: KeyVault
    let requireManifest: Bool
    private let fetcher: EnvelopeFetcher
    private let defaults: UserDefaults
    private let envelopeKey: String
    private let lastFetchKey: String
    private let baselineHostPins: [String]

    private let stateLock = NSLock()
    private var activePins: [String]
    private var sslDone = false
    private var sessionRefreshed = false
    // Set by refreshFromRemote when the manifest couldn't be reached, so handlePinFailure doesn't spend its one refresh.
    private var lastFetchFailedOnNetwork = false
    private var loadTask: Task<Bool, Never>?
    private let refreshLock = AsyncLock()

    init(host: String, manifestUrl: String, vault: KeyVault, requireManifest: Bool = true,
         fetcher: EnvelopeFetcher? = nil, defaults: UserDefaults? = nil) {
        self.host = host
        self.vault = vault
        self.requireManifest = requireManifest
        self.fetcher = fetcher ?? HttpEnvelopeFetcher(manifestUrl: manifestUrl)
        self.defaults = defaults ?? UserDefaults(suiteName: Self.defaultsSuite) ?? .standard
        self.envelopeKey = "\(Self.prefManifestEnvelope)_\(host)"
        self.lastFetchKey = "\(Self.prefLastFetchAt)_\(host)"
        var seen = Set<String>()
        self.baselineHostPins = (vault.baselinePins[host] ?? []).filter { seen.insert($0).inserted }
        self.activePins = baselineHostPins
        PinningEvents.log("[\(host)] init: \(baselineHostPins.count) baseline pin(s), \(vault.verifyAnchors.count) anchor(s)")
        loadTask = launchLoad()
    }

    // MARK: EventIoSslPinning

    var isReady: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return sslDone
    }

    func awaitReady() async -> Bool {
        _ = await currentLoadTask()?.value
        return isReady
    }

    func retry() async -> Bool {
        PinningEvents.log("[\(host)] retrying manifest load")
        let task = launchLoad()
        setLoadTask(task)
        _ = await task.value
        return isReady
    }

    func makeURLSession(configuration: URLSessionConfiguration) -> URLSession {
        URLSession(configuration: configuration, delegate: PinningSessionDelegate(manager: self), delegateQueue: nil)
    }

    // MARK: Pins

    func currentPins() -> [String] {
        stateLock.lock(); defer { stateLock.unlock() }
        return activePins
    }

    /// True if any certificate in the chain has a pinned SPKI. No pins never means "not pinned".
    func matches(_ chainPins: [String]) -> Bool {
        let pins = Set(currentPins())
        return !pins.isEmpty && chainPins.contains(where: pins.contains)
    }

    private func currentLoadTask() -> Task<Bool, Never>? {
        stateLock.lock(); defer { stateLock.unlock() }
        return loadTask
    }

    private func setLoadTask(_ task: Task<Bool, Never>) {
        stateLock.lock(); loadTask = task; stateLock.unlock()
    }

    private func setReady(_ ready: Bool) {
        stateLock.lock(); sslDone = ready; stateLock.unlock()
    }

    private func applyManifest(_ manifest: VerifiedManifest) {
        var seen = Set<String>()
        let merged = (baselineHostPins + (manifest.pins[host] ?? [])).filter { seen.insert($0).inserted }
        stateLock.lock(); activePins = merged; stateLock.unlock()
    }

    // MARK: Load / refresh

    private func launchLoad() -> Task<Bool, Never> {
        Task { [weak self] in
            guard let self = self else { return false }
            var ready = await self.bootstrap()
            if !ready && !self.requireManifest && !self.baselineHostPins.isEmpty {
                PinningEvents.log("[\(self.host)] no verified manifest, requireManifest is off: using baseline pins")
                PinningEvents.applied(["srcSsl": "baseline", "host": self.host])
                ready = true
            }
            self.setReady(ready)
            PinningEvents.log("[\(self.host)] ready=\(ready), active pins=\(self.currentPins())")
            return ready
        }
    }

    private func bootstrap() async -> Bool {
        if vault.verifyAnchors.isEmpty || baselineHostPins.isEmpty {
            PinningEvents.log("[\(host)] vault has no anchors or no baseline pins for this host, failing closed")
            PinningEvents.manifestFetchFailed("vault_invalid")
            return false
        }
        guard let cached = defaults.string(forKey: envelopeKey) else {
            PinningEvents.log("[\(host)] no cached manifest, fetching remote")
            return await refreshFromRemote()
        }
        let verified = verify(cached)
        let now = Int64(Date().timeIntervalSince1970)
        let fresh = verified.map { !$0.isExpired(now: now) } ?? false
        let lastFetched = Int64(defaults.double(forKey: lastFetchKey))
        let recent = now - lastFetched < Self.refreshIntervalSeconds
        if let verified = verified, fresh, recent {
            PinningEvents.log("[\(host)] using cached manifest v\(verified.ver)")
            applyManifest(verified)
            PinningEvents.applied(["srcSsl": "cached", "version": verified.ver, "host": host])
            return true
        }
        PinningEvents.log("[\(host)] cached manifest unusable (verified=\(verified != nil), fresh=\(fresh), recent=\(recent))")
        clearCache()
        let result = await refreshFromRemote()
        PinningEvents.manifestFetchFailed("cache_invalid", data: [
            "verified": verified != nil, "passesFreshness": fresh, "currentTime": now,
            "lastFetchedTime": lastFetched, "isNewerCache": recent, "refreshIntervalSeconds": Self.refreshIntervalSeconds
        ])
        return result
    }

    /// Called when a live pin check fails: refreshes at most once per session, collapsing parallel failures.
    func handlePinFailure() async -> PinFailureAction {
        await refreshLock.withLock {
            if hasRefreshedThisSession() {
                PinningEvents.log("[\(host)] pin failure: refresh already used this session, failing closed")
                return .FAIL_CLOSED
            }
            PinningEvents.log("[\(host)] pin failure: refreshing manifest once")
            let ready = await refreshFromRemote()
            markSessionRefreshed(ready: ready)
            return ready ? .RETRY_WITH_NEW_PINS : .FAIL_CLOSED
        }
    }

    private func hasRefreshedThisSession() -> Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return sessionRefreshed
    }

    private func markSessionRefreshed(ready: Bool) {
        stateLock.lock(); defer { stateLock.unlock() }
        // A failed refresh keeps the pins already active (they are still valid), so it must not mark pinning as not
        // ready: that would stop every device-key registration for the rest of the process. Only a success raises it.
        if ready { sslDone = true }
        // A refresh that never reached the server doesn't use up the session's one refresh.
        sessionRefreshed = !lastFetchFailedOnNetwork
    }

    /// fetch → verify → expiry → pins for `host` only → union with baseline → apply → cache.
    private func refreshFromRemote() async -> Bool {
        let envelope: String
        let result = await fetcher.fetch()
        if case .networkError = result { setLastFetchFailedOnNetwork(true) } else { setLastFetchFailedOnNetwork(false) }
        switch result {
        case .success(let body):
            envelope = body
        case .httpError(let code):
            PinningEvents.log("[\(host)] manifest fetch failed: HTTP \(code)")
            PinningEvents.manifestFetchFailed("http_\(code)")
            return false
        case .networkError:
            PinningEvents.log("[\(host)] manifest fetch failed: network error")
            PinningEvents.manifestFetchFailed("network")
            return false
        }
        guard let verified = verify(envelope) else {
            PinningEvents.log("[\(host)] manifest rejected: signature does not match any anchor")
            PinningEvents.manifestFetchFailed("signature")
            return false
        }
        if verified.isExpired() {
            PinningEvents.manifestFetchFailed("expired", data: [
                "currentTime": Int64(Date().timeIntervalSince1970), "envelopeExpiry": verified.exp
            ])
            return false
        }
        if (verified.pins[host] ?? []).isEmpty {
            // A verified manifest that doesn't list this host adds no pins but must not remove the baseline
            // (bootstrap already failed closed if there is none), so carry on with the baseline pins alone.
            PinningEvents.log("[\(host)] manifest v\(verified.ver) has no pins for this host, using baseline pins")
            PinningEvents.manifestFetchFailed("no_known_hosts", data: ["host": host])
        }
        PinningEvents.log("[\(host)] applied remote manifest v\(verified.ver) (kid=\(verified.kid ?? "-"))")
        applyManifest(verified)
        defaults.set(envelope, forKey: envelopeKey)
        defaults.set(Date().timeIntervalSince1970, forKey: lastFetchKey)
        PinningEvents.applied(["kid": verified.kid ?? "", "srcSsl": "remote", "version": verified.ver, "host": host])
        return true
    }

    private func setLastFetchFailedOnNetwork(_ value: Bool) {
        stateLock.lock(); lastFetchFailedOnNetwork = value; stateLock.unlock()
    }

    private func clearCache() {
        defaults.removeObject(forKey: envelopeKey)
        defaults.removeObject(forKey: lastFetchKey)
    }

    /// Verifies `{ "payload": <base64url>, "sig": <base64url> }` with ECDSA P-256 / SHA-256 against each anchor
    /// (any match is enough, so signing keys can rotate) and only then parses the payload. Nil on any failure.
    func verify(_ envelopeJson: String) -> VerifiedManifest? {
        guard let outer = (try? JSONSerialization.jsonObject(with: Data(envelopeJson.utf8))) as? [String: Any],
              let payloadString = outer["payload"] as? String, !payloadString.isEmpty,
              let sigString = outer["sig"] as? String, !sigString.isEmpty,
              let payload = Data(base64AnyEncoded: payloadString),
              let sig = Data(base64AnyEncoded: sigString) else { return nil }
        let signed = vault.verifyAnchors.contains { anchor in
            guard let key = SPKI.ecP256PublicKey(fromBase64Der: anchor) else { return false }
            return SecKeyVerifySignature(key, .ecdsaSignatureMessageX962SHA256, payload as CFData, sig as CFData, nil)
        }
        guard signed, let json = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any] else { return nil }
        return Self.parseManifest(json)
    }

    static func parseManifest(_ json: [String: Any]) -> VerifiedManifest? {
        guard let domains = json["domains"] as? [String: Any],
              let ver = (json["ver"] as? NSNumber)?.intValue,
              let exp = (json["exp"] as? NSNumber)?.int64Value else { return nil }
        var pins: [String: [String]] = [:]
        for (domain, value) in domains {
            if let list = (value as? [String: Any])?["pins"] as? [String] { pins[domain] = list }
        }
        let kid = (json["kid"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        return VerifiedManifest(ver: ver, iat: (json["iat"] as? NSNumber)?.int64Value ?? 0, exp: exp, kid: kid, pins: pins)
    }
}

/// Plain HTTPS fetch of the manifest: the envelope's signature, not the transport, is the trust boundary.
internal struct HttpEnvelopeFetcher: EnvelopeFetcher {
    let manifestUrl: String

    func fetch() async -> SslEnvelopeResult {
        guard let url = URL(string: manifestUrl) else { return .networkError }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = SslPinManager.manifestFetchTimeout
        config.timeoutIntervalForResource = SslPinManager.manifestFetchTimeout
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, response) = try await session.dataCompat(for: URLRequest(url: url))
            guard let http = response as? HTTPURLResponse else { return .networkError }
            guard (200..<300).contains(http.statusCode) else { return .httpError(http.statusCode) }
            return .success(String(data: data, encoding: .utf8) ?? "")
        } catch {
            return .networkError
        }
    }
}

/// Enforces the pin set for the manager's host after the system trust evaluation; other hosts are untouched.
/// A mismatch asks the manager for a one-shot manifest refresh and re-checks, otherwise the request fails closed.
internal final class PinningSessionDelegate: NSObject, URLSessionDelegate {

    private let manager: SslPinManager

    init(manager: SslPinManager) {
        self.manager = manager
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let host = challenge.protectionSpace.host
        guard host.caseInsensitiveCompare(manager.host) == .orderedSame else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        guard SecTrustEvaluateWithError(trust, nil) else {
            PinningEvents.log("[\(host)] system trust evaluation failed")
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let chainPins = Self.chainPins(trust)
        if manager.matches(chainPins) {
            PinningEvents.log("[\(host)] pin check passed")
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        PinningEvents.log("[\(host)] pin check FAILED: chain \(chainPins) vs pins \(manager.currentPins())")
        // Refresh only after the initial load finished; before that a second load would race it.
        guard manager.isReady else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let manager = self.manager
        Task {
            let action = await manager.handlePinFailure()
            PinningEvents.validationFailedAndRefreshing(host: host, data: [
                "sslDone": true, "refreshAction": action.rawValue, "requireManifest": manager.requireManifest
            ])
            if action == .RETRY_WITH_NEW_PINS && manager.matches(chainPins) {
                PinningEvents.log("[\(host)] pin check passed after manifest refresh")
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                PinningEvents.log("[\(host)] pin check still FAILED after refresh (\(action.rawValue)), failing closed")
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }
    }

    private static func chainPins(_ trust: SecTrust) -> [String] {
        var certificates: [SecCertificate] = []
        if #available(iOS 15.0, macOS 12.0, tvOS 15.0, *) {
            certificates = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        } else {
            for index in 0..<SecTrustGetCertificateCount(trust) {
                if let cert = SecTrustGetCertificateAtIndex(trust, index) { certificates.append(cert) }
            }
        }
        return certificates.compactMap { SecCertificateCopyKey($0) }.compactMap(SPKI.pin(of:))
    }
}

/// Minimal async mutex (FIFO) so a refresh or registration runs one at a time without blocking a thread.
internal actor AsyncLock {
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func lock() async {
        if !locked { locked = true; return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func unlock() {
        if waiters.isEmpty { locked = false } else { waiters.removeFirst().resume() }
    }

    nonisolated func withLock<T>(_ body: () async throws -> T) async rethrows -> T {
        await lock()
        do {
            let value = try await body()
            await unlock()
            return value
        } catch {
            await unlock()
            throw error
        }
    }
}

internal extension URLSession {
    /// `data(for:)` that also runs on tvOS 13/14 and macOS 10.15/11 (iOS is 15+).
    func dataCompat(for request: URLRequest) async throws -> (Data, URLResponse) {
        try await withCheckedThrowingContinuation { continuation in
            let task = dataTask(with: request) { data, response, error in
                if let error = error {
                    continuation.resume(throwing: error)
                } else if let data = data, let response = response {
                    continuation.resume(returning: (data, response))
                } else {
                    continuation.resume(throwing: URLError(.badServerResponse))
                }
            }
            task.resume()
        }
    }
}
