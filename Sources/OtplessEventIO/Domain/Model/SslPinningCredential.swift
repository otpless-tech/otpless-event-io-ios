import Foundation

/// SSL pinning material shipped with the calling SDK's release; event-io ships none of it.
///
/// - Parameters:
///   - manifestUrl: CDN URL of the signed pin manifest envelope.
///   - saltHex: 16-byte XOR salt, hex-encoded.
///   - verifyAnchorsHex: XOR-obfuscated, newline-separated base64 SPKI keys that sign the manifest.
///   - baselinePinsHex: XOR-obfuscated `host\tpin\tpin` lines; these pins always stay trusted.
///   - requireManifest: true (default) keeps pinning not ready until a verified manifest loads. False falls back to
///     the baseline pins alone when the manifest can't be loaded or verified, so requests still go out, pinned.
public struct SslPinningCredential: Hashable, Sendable {
    public let manifestUrl: String
    public let saltHex: String
    public let verifyAnchorsHex: String
    public let baselinePinsHex: String
    public let requireManifest: Bool

    public init(manifestUrl: String, saltHex: String, verifyAnchorsHex: String, baselinePinsHex: String, requireManifest: Bool = true) {
        self.manifestUrl = manifestUrl
        self.saltHex = saltHex
        self.verifyAnchorsHex = verifyAnchorsHex
        self.baselinePinsHex = baselinePinsHex
        self.requireManifest = requireManifest
    }
}
