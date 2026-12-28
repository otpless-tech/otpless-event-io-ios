import Foundation

/// SSL pinning for one host, shared by the Auth and Intelligence SDKs. The host comes from the base URL the caller
/// passes in; requests to any other host on the same session are not pinned.
///
/// Pins for that host come from the caller's `SslPinningCredential` (baseline pins) plus a signed, refreshable
/// manifest. Loading starts in the background on `instance(baseUrl:credential:)`; call `awaitReady()` before the
/// first request.
public protocol EventIoSslPinning: AnyObject, Sendable {

    /// True once a verified manifest has been applied.
    var isReady: Bool { get }

    /// Waits for the cached or remote manifest load to finish; returns `isReady`.
    func awaitReady() async -> Bool

    /// Always runs the manifest load again (cached envelope, then remote) and waits for it; returns `isReady`.
    /// Check `isReady` first if a load is only wanted when not ready, e.g. once back online after a no-internet failure.
    func retry() async -> Bool

    /// A session that enforces the pins for this host.
    func makeURLSession(configuration: URLSessionConfiguration) -> URLSession
}

public extension EventIoSslPinning {
    func retry() async -> Bool { await awaitReady() }
}

public enum EventIoSslPinningFactory {

    private static let lock = NSLock()
    private static var instances: [String: SslPinManager] = [:]

    /// One instance per host of `baseUrl`; nil if `baseUrl` has no host.
    public static func instance(baseUrl: String, credential: SslPinningCredential) -> EventIoSslPinning? {
        guard let host = URL(string: baseUrl)?.host?.lowercased(), !host.isEmpty else { return nil }
        lock.lock(); defer { lock.unlock() }
        if let existing = instances[host] { return existing }
        let manager = SslPinManager(host: host, manifestUrl: credential.manifestUrl, vault: KeyVaultDecoder.decode(credential),
                                    requireManifest: credential.requireManifest)
        instances[host] = manager
        return manager
    }
}
