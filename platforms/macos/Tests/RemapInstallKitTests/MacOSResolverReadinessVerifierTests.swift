// SPDX-License-Identifier: GPL-3.0-or-later
@testable import RemapInstallKit
import Synchronization
import Testing

@Test
func resolverReadinessRequiresConsecutiveExactSystemObservations() async throws {
    let observations = Mutex([true, false, true, true])
    let count = Mutex(0)
    // The deadline is not under test here, and a shared CI runner can
    // deschedule this task for longer than any short one.
    let verifier = MacOSResolverReadinessVerifier(
        timeout: .seconds(600),
        retryDelay: .milliseconds(1),
        requiredConsecutiveObservations: 2
    )

    try await verifier.wait {
        count.withLock { $0 += 1 }
        return observations.withLock { values in values.removeFirst() }
    }

    #expect(count.withLock { $0 } == 4)
}

@Test
func resolverReadinessRejectsListenerHealthWithoutSystemDNS() async {
    let verifier = MacOSResolverReadinessVerifier(
        timeout: .milliseconds(10),
        retryDelay: .milliseconds(1),
        requiredConsecutiveObservations: 2
    )

    await #expect(throws: InstallError.self) {
        try await verifier.wait { false }
    }
}

@Test
func aStalledSleepIsFollowedByAnObservationBeforeTheDeadlineIsJudged() async throws {
    let count = Mutex(0)
    let verifier = MacOSResolverReadinessVerifier(
        timeout: .milliseconds(20),
        retryDelay: .milliseconds(1),
        requiredConsecutiveObservations: 2
    )

    // Every sleep overshoots the whole deadline, as on a machine that descheduled
    // the installer. The second observation still happens, and settles it.
    try await verifier.wait(clock: StallingClock(stall: .seconds(30))) {
        count.withLock { $0 += 1 }
        return true
    }

    #expect(count.withLock { $0 } == 2)
}

@Test
func aStalledSleepStillGivesUpAfterLookingOnceMore() async {
    let count = Mutex(0)
    let verifier = MacOSResolverReadinessVerifier(
        timeout: .milliseconds(20),
        retryDelay: .milliseconds(1),
        requiredConsecutiveObservations: 2
    )

    await #expect(throws: InstallError.self) {
        try await verifier.wait(clock: StallingClock(stall: .seconds(30))) {
            count.withLock { $0 += 1 }
            return false
        }
    }
    #expect(count.withLock { $0 } == 2)
}

/// A clock whose every sleep returns `stall` after the time it was asked to wake,
/// without waiting at all.
private final class StallingClock: Clock {
    struct Instant: InstantProtocol {
        let offset: Duration

        func advanced(by duration: Duration) -> Self {
            Self(offset: offset + duration)
        }

        func duration(to other: Self) -> Duration {
            other.offset - offset
        }

        static func < (lhs: Self, rhs: Self) -> Bool {
            lhs.offset < rhs.offset
        }
    }

    private let stall: Duration
    private let current = Mutex(Instant(offset: .zero))

    init(stall: Duration) {
        self.stall = stall
    }

    var now: Instant {
        current.withLock { $0 }
    }

    var minimumResolution: Duration {
        .zero
    }

    func sleep(until deadline: Instant, tolerance _: Duration?) async throws {
        current.withLock { $0 = deadline.advanced(by: stall) }
    }
}
