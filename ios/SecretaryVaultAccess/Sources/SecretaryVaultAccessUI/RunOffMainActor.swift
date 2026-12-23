/// Run a synchronous session call off the calling actor, suspending the
/// `@MainActor` caller instead of blocking it (#736). A session call can wait on
/// the session's lock behind a whole sync pass (disk I/O, every block's BLAKE3
/// fingerprint, a merge and its signature), so running it inline froze the UI.
///
/// The same shape as `SecretaryKit.runOffMainActor`, which is internal to that
/// package: a `nonisolated async` function hops onto the global concurrent
/// executor (SE-0338), and the `sending` result carries the non-`Sendable`
/// return (`[RecordView]`, `[BlockSummary]`) back across the boundary. `work`
/// must capture only `Sendable` values: the session and plain bytes / strings.
///
/// If this package adopts Swift 6.2's `NonisolatedNonsendingByDefault`, mark
/// this `@concurrent`, or it runs on the caller's actor again.
nonisolated func runOffMainActor<T>(_ work: @Sendable () throws -> T) async rethrows -> sending T {
    try work()
}
