import Foundation

/// Bounded FIFO buffer for events pushed before `initialize`; when full, the oldest is dropped (Android
/// `PendingEventBuffer`). Not thread-safe: guard it with the caller's lock.
internal struct PendingEventBuffer<T> {

    private let capacity: Int
    private var items: [T] = []

    init(capacity: Int) {
        self.capacity = capacity
    }

    var count: Int { items.count }

    mutating func add(_ item: T) {
        if items.count >= capacity { items.removeFirst() }
        items.append(item)
    }

    /// Returns all items in insertion order and clears the buffer.
    mutating func drain() -> [T] {
        defer { items.removeAll() }
        return items
    }
}
