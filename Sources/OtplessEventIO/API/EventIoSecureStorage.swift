import Foundation
import Security

/// String key-value storage in the Keychain (generic passwords, this device only, readable after first unlock).
/// iOS counterpart of Android event-io's `EventIoSecureStorage`; `service` plays the role of the prefs file name,
/// so each caller keeps its values apart.
public final class EventIoSecureStorage: @unchecked Sendable {

    private let service: String
    private let lock = NSLock()

    public init(service: String) {
        self.service = service
    }

    /// Stores `value`; returns false when the Keychain refused it (e.g. locked before the first unlock).
    @discardableResult
    public func saveString(_ value: String, forKey key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let data = Data(value.utf8)
        let query = baseQuery(key)
        var status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, nil)
        }
        return status == errSecSuccess
    }

    /// The stored value, or an empty string if it is missing or unreadable.
    public func getString(forKey key: String) -> String {
        (try? readString(forKey: key)) ?? ""
    }

    /// The stored value, or nil if there is none. Throws `KeychainError` only while the Keychain is locked
    /// (`errSecInteractionNotAllowed`, e.g. a background launch before the first unlock after a reboot): the value may
    /// well exist then, so callers must not treat it as missing. Other errors read as missing, as `getString` does.
    public func readString(forKey key: String) throws -> String? {
        lock.lock(); defer { lock.unlock() }
        var query = baseQuery(key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecInteractionNotAllowed { throw KeychainError(status: status) }
        guard status == errSecSuccess else { return nil }
        guard let data = result as? Data, let value = String(data: data, encoding: .utf8), !value.isEmpty else { return nil }
        return value
    }

    public func delete(forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        SecItemDelete(baseQuery(key) as CFDictionary)
    }

    public func deleteAll() {
        lock.lock(); defer { lock.unlock() }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func baseQuery(_ key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
    }
}

/// The Keychain could not be read; `status` is the `OSStatus` (e.g. `errSecInteractionNotAllowed` while locked).
public struct KeychainError: Error, LocalizedError, Sendable {
    public let status: OSStatus
    public init(status: OSStatus) { self.status = status }
    public var errorDescription: String? { "Keychain unavailable (OSStatus \(status))" }
}
