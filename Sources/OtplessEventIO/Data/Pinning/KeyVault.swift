import Foundation
import Security

/// Decoded `SslPinningCredential`; empty values mean decoding failed (pinning then fails closed).
internal struct KeyVault {
    let verifyAnchors: [String]
    let baselinePins: [String: [String]]
}

/// Decodes the XOR-obfuscated anchor / baseline-pin blobs of an `SslPinningCredential`.
/// Fail-closed: any failure leaves that part empty and fires telemetry. Nothing here throws.
internal enum KeyVaultDecoder {

    static let idVerifyAnchors = "verify_anchors"
    static let idBaselinePins = "baseline_pins"

    static func decode(_ credential: SslPinningCredential) -> KeyVault {
        KeyVault(
            verifyAnchors: load(idVerifyAnchors, credential.saltHex, credential.verifyAnchorsHex, parseAnchors) ?? [],
            baselinePins: load(idBaselinePins, credential.saltHex, credential.baselinePinsHex, parsePins) ?? [:]
        )
    }

    static func parseAnchors(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).map(String.init).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
    }

    static func parsePins(_ text: String) -> [String: [String]] {
        var result: [String: [String]] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "\t").map(String.init)
            guard parts.count >= 2 else { continue }
            result[parts[0]] = Array(parts.dropFirst())
        }
        return result
    }

    static func xor(_ input: Data, salt: Data) -> Data {
        let saltBytes = [UInt8](salt)
        return Data(input.enumerated().map { $0.element ^ saltBytes[$0.offset % saltBytes.count] })
    }

    private static func load<T>(_ id: String, _ saltHex: String, _ cipherHex: String, _ parse: (String) -> T) -> T? {
        guard let salt = Data(hex: saltHex), !salt.isEmpty,
              let cipher = Data(hex: cipherHex),
              let text = String(data: xor(cipher, salt: salt), encoding: .utf8) else {
            PinningEvents.vaultReadFailed(id: id, message: "malformed vault blob")
            PinningEvents.log("vault: failed to decode \(id)")
            return nil
        }
        return parse(text)
    }
}

/// SubjectPublicKeyInfo helpers: iOS hands out raw keys, pins and anchors are over / in DER SPKI.
internal enum SPKI {

    // ASN.1 SPKI headers by key type and size, prepended to SecKeyCopyExternalRepresentation output.
    private static let rsa2048Header: [UInt8] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00
    ]
    private static let rsa3072Header: [UInt8] = [
        0x30, 0x82, 0x01, 0xa2, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x8f, 0x00
    ]
    private static let rsa4096Header: [UInt8] = [
        0x30, 0x82, 0x02, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x03, 0x82, 0x02, 0x0f, 0x00
    ]
    static let ecP256Header: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
    ]
    private static let ecP384Header: [UInt8] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
        0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00
    ]

    /// DER SPKI of `key`, or nil for a key type/size without a known header.
    static func der(of key: SecKey) -> Data? {
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let raw = SecKeyCopyExternalRepresentation(key, nil) as Data? else { return nil }
        let type = attributes[kSecAttrKeyType as String] as? String
        let bits = attributes[kSecAttrKeySizeInBits as String] as? Int ?? 0
        let header: [UInt8]?
        if type == (kSecAttrKeyTypeRSA as String) {
            switch bits {
            case 2048: header = rsa2048Header
            case 3072: header = rsa3072Header
            case 4096: header = rsa4096Header
            default: header = nil
            }
        } else if type == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            switch bits {
            case 256: header = ecP256Header
            case 384: header = ecP384Header
            default: header = nil
            }
        } else {
            header = nil
        }
        guard let header = header else { return nil }
        return Data(header) + raw
    }

    /// `sha256/<base64>` pin of `key`'s SPKI, the format OkHttp's CertificatePinner uses.
    static func pin(of key: SecKey) -> String? {
        der(of: key).map { "sha256/" + CanonicalRequest.sha256($0).base64EncodedString() }
    }

    /// EC P-256 public key from base64 DER SPKI (the manifest anchors).
    static func ecP256PublicKey(fromBase64Der base64: String) -> SecKey? {
        guard let der = Data(base64AnyEncoded: base64), der.count > ecP256Header.count,
              der.prefix(ecP256Header.count) == Data(ecP256Header) else { return nil }
        let raw = der.dropFirst(ecP256Header.count)
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256
        ]
        return SecKeyCreateWithData(Data(raw) as CFData, attributes as CFDictionary, nil)
    }
}
