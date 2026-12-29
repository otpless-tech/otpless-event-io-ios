import Foundation

/// Handshake results per app id and environment, in the Keychain. Unreadable values are treated as missing,
/// which makes the next register() re-run the handshake.
internal final class DeviceKeyStorage {

    private static let servicePrefix = "eventio_device_key_secure_"
    private static let keyId = "key_id"
    private static let keyClockOffset = "clock_offset_ms"

    private let storage: EventIoSecureStorage

    init(suffix: String) {
        storage = EventIoSecureStorage(service: Self.servicePrefix + suffix)
    }

    var clockOffsetMs: Int64 { Int64(storage.getString(forKey: Self.keyClockOffset)) ?? 0 }

    /// The stored App Attest key id, or nil if none. Throws `KeychainError` when the Keychain can't be read (locked),
    /// which must not be taken for "no key": that would register a new key on every locked launch.
    func loadKeyId() throws -> String? { try storage.readString(forKey: Self.keyId) }

    /// Returns false if any value could not be stored; the key then works in this process only.
    @discardableResult
    func save(keyId: String, clockOffsetMs: Int64) -> Bool {
        var saved = storage.saveString(keyId, forKey: Self.keyId)
        saved = storage.saveString(String(clockOffsetMs), forKey: Self.keyClockOffset) && saved
        return saved
    }

    func clear() { storage.deleteAll() }
}
