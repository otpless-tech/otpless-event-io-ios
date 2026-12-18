import Foundation

/// Makes caller-supplied event data safe for `JSONSerialization`, which raises an Objective-C exception (not a Swift
/// error, so `try` can't catch it and the host app crashes) on values that aren't JSON: dates, URLs, custom types,
/// NaN or infinite numbers. Such values are sent as their text instead.
internal enum JSONSanitizer {

    static func object(_ dictionary: [String: Any]) -> [String: Any] {
        if JSONSerialization.isValidJSONObject(dictionary) { return dictionary }
        return dictionary.mapValues(value)
    }

    static func value(_ value: Any) -> Any {
        switch value {
        case is NSNull, is String:
            return value
        case let number as NSNumber:
            // Bool and integers pass; NaN and infinity have no JSON form.
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return number }
            let double = number.doubleValue
            return double.isFinite ? number : String(describing: double)
        case let dictionary as [String: Any]:
            return dictionary.mapValues(Self.value)
        case let dictionary as [AnyHashable: Any]:
            var result: [String: Any] = [:]
            for (key, element) in dictionary { result["\(key.base)"] = Self.value(element) }
            return result
        case let array as [Any]:
            return array.map(Self.value)
        case let date as Date:
            return ISO8601DateFormatter().string(from: date)
        case let url as URL:
            return url.absoluteString
        default:
            return String(describing: value)
        }
    }
}

/// The events server answered with a non-2xx status. `retryable` is false for a rejection that would fail again
/// (4xx other than 408 and 429): such an event is dropped instead of blocking the retry queue.
internal struct EventHttpError: Error, LocalizedError {
    let statusCode: Int

    var retryable: Bool { statusCode >= 500 || statusCode == 408 || statusCode == 429 }
    var errorDescription: String? { "Events server answered HTTP \(statusCode)" }
}
