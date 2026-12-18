import Foundation
import Security

/// Signing-key operations; separated from the Keychain so tests can use an in-memory key.
internal protocol DeviceKeyStore: AnyObject {
    func hasKey(tag: String) -> Bool
    /// Creates a new key for `tag` (replacing any old one) and returns where it lives.
    func generate(tag: String) throws -> SecurityLevel
    /// DER SubjectPublicKeyInfo of the key's public half.
    func publicKeyDer(tag: String) throws -> Data
    /// ECDSA P-256 / SHA-256 signature over `data`, DER encoded (same as Java's SHA256withECDSA).
    func sign(tag: String, data: Data) throws -> Data
    func delete(tag: String)
}

internal struct KeyStoreError: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// EC P-256 signing key in the Secure Enclave; where there is none (simulator, old Macs) a Keychain software key
/// is created instead. The private key never leaves the device.
internal final class SecureEnclaveKeyStore: DeviceKeyStore {

    func hasKey(tag: String) -> Bool { privateKey(tag: tag) != nil }

    func generate(tag: String) throws -> SecurityLevel {
        delete(tag: tag)
        if let _ = try? createKey(tag: tag, secureEnclave: true) { return .SECURE_ENCLAVE }
        delete(tag: tag)
        try createKey(tag: tag, secureEnclave: false)
        return .SOFTWARE
    }

    func publicKeyDer(tag: String) throws -> Data {
        guard let key = privateKey(tag: tag), let publicKey = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw KeyStoreError(message: "No key for tag")
        }
        return Data(SPKI.ecP256Header) + raw
    }

    func sign(tag: String, data: Data) throws -> Data {
        guard let key = privateKey(tag: tag) else { throw KeyStoreError(message: "No key for tag") }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) as Data? else {
            throw error?.takeRetainedValue() ?? KeyStoreError(message: "Signing failed")
        }
        return signature
    }

    func delete(tag: String) {
        SecItemDelete(query(tag: tag) as CFDictionary)
    }

    @discardableResult
    private func createKey(tag: String, secureEnclave: Bool) throws -> SecKey {
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            secureEnclave ? .privateKeyUsage : [],
            &accessError
        ) else {
            throw accessError?.takeRetainedValue() ?? KeyStoreError(message: "Access control failed")
        }
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessControl as String: access
            ] as [String: Any]
        ]
        if secureEnclave {
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error?.takeRetainedValue() ?? KeyStoreError(message: "Key generation failed")
        }
        return key
    }

    private func privateKey(tag: String) -> SecKey? {
        var query = self.query(tag: tag)
        query[kSecReturnRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let result = result,
              CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        return (result as! SecKey)
    }

    private func query(tag: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
    }
}

/// Handshake results per app id and environment, in the Keychain. Unreadable values are treated as missing,
/// which makes the next register() re-run the handshake.
internal final class DeviceKeyStorage {

    private static let servicePrefix = "eventio_device_key_secure_"
    private static let keyId = "key_id"
    private static let keyClockOffset = "clock_offset_ms"
    private static let keySecurityLevel = "security_level"
    private static let keyAppAttestKeyId = "app_attest_key_id"

    private let storage: EventIoSecureStorage

    init(suffix: String) {
        storage = EventIoSecureStorage(service: Self.servicePrefix + suffix)
    }

    var keyId: String? {
        let value = storage.getString(forKey: Self.keyId)
        return value.isEmpty ? nil : value
    }

    var clockOffsetMs: Int64 { Int64(storage.getString(forKey: Self.keyClockOffset)) ?? 0 }

    var securityLevel: SecurityLevel { SecurityLevel(rawValue: storage.getString(forKey: Self.keySecurityLevel)) ?? .SOFTWARE }

    /// App Attest key id when the device key is an App Attest key; nil for the Secure Enclave key.
    var appAttestKeyId: String? {
        let value = storage.getString(forKey: Self.keyAppAttestKeyId)
        return value.isEmpty ? nil : value
    }

    /// The stored key id, or nil if none. Throws `KeychainError` when the Keychain can't be read (locked), which
    /// must not be taken for "no key": that would register a new key on every locked launch.
    func loadKeyId() throws -> String? { try storage.readString(forKey: Self.keyId) }

    /// Returns false if any value could not be stored; the key then works in this process only.
    @discardableResult
    func save(keyId: String, clockOffsetMs: Int64, securityLevel: SecurityLevel, appAttestKeyId: String? = nil) -> Bool {
        var saved = storage.saveString(keyId, forKey: Self.keyId)
        saved = storage.saveString(String(clockOffsetMs), forKey: Self.keyClockOffset) && saved
        saved = storage.saveString(securityLevel.rawValue, forKey: Self.keySecurityLevel) && saved
        if let appAttestKeyId = appAttestKeyId {
            saved = storage.saveString(appAttestKeyId, forKey: Self.keyAppAttestKeyId) && saved
        }
        return saved
    }

    func clear() { storage.deleteAll() }
}
