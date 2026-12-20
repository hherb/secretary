package org.secretary.sync.ui

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

@OptIn(ExperimentalCoroutinesApi::class)
class NowMsTicksTest {
    @Test
    fun emitsImmediatelyThenOncePerPeriod() = runTest {
        val seen = mutableListOf<ULong>()
        backgroundScope.launch {
            nowMsTicks(periodMs = 30_000L, clock = { testScheduler.currentTime.toULong() })
                .collect { seen += it }
        }
        runCurrent()
        assertEquals(listOf(0uL), seen) // first value without waiting a period

        advanceTimeBy(29_999L)
        runCurrent()
        assertEquals(listOf(0uL), seen) // nothing before the period elapses

        advanceTimeBy(1L)
        runCurrent()
        advanceTimeBy(30_000L)
        runCurrent()
        assertEquals(listOf(0uL, 30_000uL, 60_000uL), seen) // label re-derives while idle (#246)
    }
}
