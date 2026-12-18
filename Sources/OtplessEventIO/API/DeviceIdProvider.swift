import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Device identifiers shared by the Headless and Intelligence SDKs (Android `DeviceIdProvider`). Device ids are the
/// same for every SDK, so a single instance is shared.
///
/// iOS has no Android id, MediaDrm id or GAID. It reports the identifier for vendor (`idfv`), which needs no user
/// permission; the advertising identifier is not read (it needs App Tracking Transparency consent).
public protocol DeviceIdProvider: Sendable {
    /// Starts collecting device ids. Repeated calls are no-ops.
    func initialize()

    /// The collected ids. Keys: `idfv`, or `idfvError` when it is unavailable.
    func getIds() -> [String: String]
}

public enum DeviceIdProviderFactory {
    public static var shared: DeviceIdProvider { DeviceIdProviderImpl.shared }
}

internal final class DeviceIdProviderImpl: DeviceIdProvider, @unchecked Sendable {

    static let shared = DeviceIdProviderImpl()

    private let lock = NSLock()
    private var ids: [String: String]?

    private init() {}

    func initialize() {
        _ = getIds()
    }

    func getIds() -> [String: String] {
        lock.lock(); defer { lock.unlock() }
        if let ids = ids { return ids }
        let collected = Self.collect()
        // idfv is nil only until the device is first unlocked after a restart: retry on the next call then.
        if collected["idfv"] != nil { ids = collected }
        return collected
    }

    private static func collect() -> [String: String] {
        #if canImport(UIKit) && !os(watchOS)
        if let idfv = UIDevice.current.identifierForVendor?.uuidString {
            return ["idfv": idfv]
        }
        return ["idfvError": "identifierForVendor unavailable"]
        #else
        return ["idfvError": "unsupported platform"]
        #endif
    }
}
