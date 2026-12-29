import Foundation
#if canImport(DeviceCheck)
import DeviceCheck
#endif

internal struct AppAttestError: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// A freshly attested App Attest key: `keyId` and Apple's `attestationObject` for it, sent with the register call.
internal struct AppAttestation {
    let keyId: String
    let attestationObject: Data
}

/// Apple App Attest, used the way the OTPless headless SDK uses it: the App Attest key is the device key. Register
/// sends its `keyId` and `attestationObject` (attested over `SHA256(challenge)`), and the backend reads the public key
/// out of the attestation. Each signed request then carries an assertion from the same key. iOS only.
internal protocol AppAttestProvider: Sendable {
    /// True only on an iOS 14+ device that supports App Attest. False on the Simulator and on every other platform;
    /// `register()` then fails with `UNSUPPORTED`.
    var isSupported: Bool { get }
    func attest(clientDataHash: Data) async throws -> AppAttestation
    func generateAssertion(keyId: String, clientDataHash: Data) async throws -> Data
}

internal struct LiveAppAttestProvider: AppAttestProvider {

    private static let maxAttestAttempts = 3
    private static let attestRetryDelayNs: UInt64 = 1_000_000_000

    var isSupported: Bool {
        #if os(iOS)
        if #available(iOS 14.0, *) {
            return DCAppAttestService.shared.isSupported
        }
        #endif
        return false
    }

    func attest(clientDataHash: Data) async throws -> AppAttestation {
        #if os(iOS)
        if #available(iOS 14.0, *) {
            let service = DCAppAttestService.shared
            let keyId = try await service.generateKey()
            // `serverUnavailable` is transient: Apple recommends retrying the attestation with the same key, so one
            // outage doesn't fail the registration.
            var attempt = 1
            while true {
                do {
                    let attestationObject = try await service.attestKey(keyId, clientDataHash: clientDataHash)
                    return AppAttestation(keyId: keyId, attestationObject: attestationObject)
                } catch where Self.isServerUnavailable(error) && attempt < Self.maxAttestAttempts {
                    try? await Task.sleep(nanoseconds: Self.attestRetryDelayNs << UInt64(attempt - 1))
                    attempt += 1
                }
            }
        }
        #endif
        throw AppAttestError(message: "App Attest is not available")
    }

    func generateAssertion(keyId: String, clientDataHash: Data) async throws -> Data {
        #if os(iOS)
        if #available(iOS 14.0, *) {
            return try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash)
        }
        #endif
        throw AppAttestError(message: "App Attest is not available")
    }

    // The helpers below only classify an error by its domain and code, so they stay platform-neutral (and testable
    // on macOS); App Attest itself is iOS-only through `isSupported`, `attest` and `generateAssertion`.

    /// Short reason for events, e.g. `dcerror_3` (`invalidKey`) or `error`.
    static func reason(for error: Error) -> String {
        #if canImport(DeviceCheck)
        let nsError = error as NSError
        if nsError.domain == DCErrorDomain { return "dcerror_\(nsError.code)" }
        #endif
        return "error"
    }

    /// Apple's attestation server could not be reached; worth retrying.
    static func isServerUnavailable(_ error: Error) -> Bool {
        #if canImport(DeviceCheck)
        let nsError = error as NSError
        if #available(iOS 14.0, macOS 11.0, tvOS 15.0, *) {
            return nsError.domain == DCErrorDomain && nsError.code == DCError.Code.serverUnavailable.rawValue
        }
        #endif
        return false
    }

    /// Apple no longer has the key (e.g. the app was reinstalled); it has to be attested again.
    static func isInvalidKey(_ error: Error) -> Bool {
        #if canImport(DeviceCheck)
        let nsError = error as NSError
        if #available(iOS 14.0, macOS 11.0, tvOS 15.0, *) {
            return nsError.domain == DCErrorDomain && nsError.code == DCError.Code.invalidKey.rawValue
        }
        #endif
        return false
    }
}
