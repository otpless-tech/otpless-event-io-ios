import Foundation
import os.log

/// Pinning telemetry; event names match Android event-io so dashboards keep working.
internal enum PinningEvents {

    private static let osLog = OSLog(subsystem: "com.otpless.eventio", category: "EventIoSslPinning")
    private static let fetchFailed = "sdk_pin_manifest_fetch_failed"
    private static let validationFailedAndRefreshing = "sdk_pin_validation_failed_refreshing_pin"
    private static let appliedEvent = "sdk_pin_applied"
    private static let vaultReadFailedEvent = "key_vault_read_failed"
    private static let sslErrorCode = "5004"

    /// Debug-only log; the message is not built in release builds.
    static func log(_ message: @autoclosure () -> String) {
        #if DEBUG
        os_log("%{public}@", log: osLog, type: .debug, message())
        #endif
    }

    static func manifestFetchFailed(_ reason: String, data: [String: Any] = [:]) {
        push(fetchFailed, data.merging(["reason": reason]) { _, new in new }, errorCode: sslErrorCode)
    }

    static func validationFailedAndRefreshing(host: String, data: [String: Any]) {
        push(validationFailedAndRefreshing, data.merging(["host": host]) { _, new in new }, errorCode: sslErrorCode)
    }

    static func applied(_ data: [String: Any]) {
        push(appliedEvent, data, errorCode: nil)
    }

    static func vaultReadFailed(id: String, message: String) {
        push(vaultReadFailedEvent, ["id": id, "error": message], errorCode: sslErrorCode)
    }

    private static func push(_ name: String, _ data: [String: Any], errorCode: String?) {
        OtplessEventIO.push(
            OtplessTrackEvent(eventType: .SDK, action: .RESPONSE, eventName: name, data: data, errorCode: errorCode)
        )
    }
}
