package com.offotp.core

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ReplayClockGuardTest {

    @Test
    fun `strict monotonic replay protection rejects same or earlier counter`() {
        assertFalse(ReplayAndClockGuard.isReplay(null, 100L))
        assertTrue(ReplayAndClockGuard.isReplay(100L, 100L))
        assertTrue(ReplayAndClockGuard.isReplay(100L, 99L))
        assertFalse(ReplayAndClockGuard.isReplay(100L, 101L))
    }

    @Test
    fun `clock rollback, forward jump, and drift streaks are flagged`() {
        val rollback = ReplayAndClockGuard.assessVerifierClock(
            currentUtcSec = 1797935900L,
            maxSeenUtcSec = 1797936000L
        )
        assertTrue(rollback.blocking)
        assertEquals(ReplayAndClockGuard.ClockStatus.ERR_CLOCK_ROLLBACK, rollback.status)

        val forwardJump = ReplayAndClockGuard.assessVerifierClock(
            currentUtcSec = 1797937000L,
            maxSeenUtcSec = 1797936000L,
            lastCheckUtcSec = 1797936000L,
            lastCheckMonoSec = 1000L,
            currentMonoSec = 1010L
        )
        assertTrue(forwardJump.blocking)
        assertEquals(ReplayAndClockGuard.ClockStatus.ERR_CLOCK_FORWARD_JUMP, forwardJump.status)

        val driftBehind = ReplayAndClockGuard.assessVerifierClock(
            currentUtcSec = 1797936100L,
            maxSeenUtcSec = 1797936000L,
            recentOffsets = listOf(1, 1, 1, 1, 1)
        )
        assertFalse(driftBehind.blocking)
        assertEquals(ReplayAndClockGuard.ClockStatus.WARN_POSSIBLE_DRIFT_BEHIND, driftBehind.status)
    }
}
