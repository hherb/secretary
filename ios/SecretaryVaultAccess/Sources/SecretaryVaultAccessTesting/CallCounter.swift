import Foundation

/// A thread-safe counter for test closures that must be `@Sendable`, such as
/// `FieldView.reveal`, which the browse VM runs off the main actor (#933).
public final class CallCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0

    public init() {}

    public func increment() { lock.withLock { calls += 1 } }

    public var count: Int { lock.withLock { calls } }
}
