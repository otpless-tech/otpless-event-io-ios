import XCTest
@testable import OtplessEventIO

final class DomainModelTests: XCTestCase {

    func test_DeviceEvent_auto_generates_a_UUID_eventId() {
        let event = DeviceEvent(
            installationId: "i",
            sessionId: "t",
            platform: "ios",
            deviceInfo: [:],
            appVersion: "1.0.0",
            appPackageName: "com.example"
        )
        let pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        let regex = try! NSRegularExpression(pattern: pattern)
        let range = NSRange(event.eventId.startIndex..., in: event.eventId)
        XCTAssertNotNil(regex.firstMatch(in: event.eventId, range: range))
    }

    func test_two_DeviceEvents_without_explicit_eventId_get_different_ids() {
        let e1 = DeviceEvent(installationId: "i", sessionId: "t", platform: "ios", deviceInfo: [:], appVersion: "1.0", appPackageName: "com.example")
        let e2 = DeviceEvent(installationId: "i", sessionId: "t", platform: "ios", deviceInfo: [:], appVersion: "1.0", appPackageName: "com.example")
        XCTAssertNotEqual(e1.eventId, e2.eventId)
    }

    func test_TrackEvent_occurredAt_defaults_to_current_time() {
        let before = Int64(Date().timeIntervalSince1970 * 1000)
        let event = TrackEvent(
            installationId: "i",
            sessionId: "t",
            appId: "app",
            eventType: .SDK,
            action: .RESPONSE,
            eventName: "test"
        )
        let after = Int64(Date().timeIntervalSince1970 * 1000)
        XCTAssertTrue(event.occurredAt >= before && event.occurredAt <= after)
    }

    func test_PendingEventBuffer_keeps_newest_up_to_capacity_in_order() {
        var buffer = PendingEventBuffer<Int>(capacity: 3)
        for i in 1...5 { buffer.add(i) }
        XCTAssertEqual(buffer.drain(), [3, 4, 5])
        XCTAssertEqual(buffer.count, 0)
    }

    func test_DeviceEvent_deviceIds_round_trip_and_old_rows_without_them() {
        let event = DeviceEvent(installationId: "i", sessionId: "s", platform: "ios", deviceInfo: [:],
                                appVersion: "1", appPackageName: "p", deviceIds: ["idfv": "X"])
        XCTAssertEqual(event.toDictionary()["deviceIds"] as? [String: String], ["idfv": "X"])
        XCTAssertEqual(DeviceEvent.from(dictionary: event.toDictionary())?.deviceIds, ["idfv": "X"])

        var old = event.toDictionary()
        old.removeValue(forKey: "deviceIds")
        XCTAssertNotNil(DeviceEvent.from(dictionary: old))
        XCTAssertNil(DeviceEvent.from(dictionary: old)?.deviceIds)
    }

    func test_TrackEvent_from_keeps_the_given_occurredAt() {
        let event = OtplessTrackEvent(eventType: .SDK, action: .REQUEST, eventName: "e")
        let track = TrackEvent.from(event: event, installationId: "i", sessionId: "s", appId: "a", occurredAt: 42)
        XCTAssertEqual(track.occurredAt, 42)
    }

    func testSanitizerMakesNonJsonValuesSerializable() throws {
        struct Custom {}
        let dict: [String: Any] = [
            "date": Date(timeIntervalSince1970: 0), "url": URL(string: "https://x.test")!, "custom": Custom(),
            "nan": Double.nan, "nested": ["inf": Double.infinity, "ok": 1], "list": [Custom(), "a"],
            "bool": true, "text": "t", "null": NSNull()
        ]
        XCTAssertFalse(JSONSerialization.isValidJSONObject(dict))
        let clean = JSONSanitizer.object(dict)
        XCTAssertTrue(JSONSerialization.isValidJSONObject(clean))
        XCTAssertEqual(clean["url"] as? String, "https://x.test")
        XCTAssertEqual(clean["bool"] as? Bool, true)
        XCTAssertEqual((clean["nested"] as? [String: Any])?["ok"] as? Int, 1)
    }

    func testOnlyServerErrorsAndThrottlingAreRetried() {
        XCTAssertTrue(EventHttpError(statusCode: 500).retryable)
        XCTAssertTrue(EventHttpError(statusCode: 503).retryable)
        XCTAssertTrue(EventHttpError(statusCode: 429).retryable)
        XCTAssertTrue(EventHttpError(statusCode: 408).retryable)
        XCTAssertFalse(EventHttpError(statusCode: 400).retryable)
        XCTAssertFalse(EventHttpError(statusCode: 404).retryable)
    }
}
