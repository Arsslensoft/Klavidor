package com.arsslensoft.klavidor.callverify

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CallVerifyTimesTest {
    /** The start of a code, for 30 and 300 seconds alike. */
    private val start = 1_200_000_000L
    private val minute = CallVerifyTimes.REVEAL_MS

    @Test
    fun aTapJustBeforeTheChangeStillShowsForAMinuteWithTheNextCode() {
        val twoSecondsLeft = start + 298
        assertTrue(CallVerifyTimes.showNext(300, twoSecondsLeft, minute))
        assertEquals(302_000L, CallVerifyTimes.coveredMs(300, twoSecondsLeft, minute))
    }

    @Test
    fun theNextCodeIsShownOnlyWhenTheCurrentOneEndsBeforeTheReveal() {
        // A little more than the minute, for an alarm the system puts off by its shortest delay
        assertTrue(CallVerifyTimes.showNext(300, start + 231, minute))
        assertFalse(CallVerifyTimes.showNext(300, start + 230, minute))
        assertFalse(CallVerifyTimes.showNext(300, start, minute))
    }

    @Test
    fun aRevealIsOverWithinTheMinuteHoweverLateItsAlarmsCome() {
        for (period in listOf(30, 300)) {
            for (second in 0 until period) {
                var shown = 0L
                while (CallVerifyTimes.redraws(minute - shown)) {
                    val delay = CallVerifyTimes.alarmDelayMs(period, start + second + shown / 1000, minute - shown)
                    shown += CallVerifyTimes.latestAlarmMs(delay)
                }
                assertTrue("$period s at $second: $shown", shown <= minute)
            }
        }
    }

    @Test
    fun evenALateAlarmComesBeforeTheLastCodeShownExpires() {
        for (period in listOf(15, 30, 60, 300)) {
            for (second in 0 until period) {
                for (left in listOf(minute, 40_000L, 6_000L)) {
                    val now = start + second
                    val delay = CallVerifyTimes.alarmDelayMs(period, now, left)
                    val latest = CallVerifyTimes.latestAlarmMs(delay)
                    assertTrue("$period s at $second, $left left", latest <= CallVerifyTimes.coveredMs(period, now, left))
                    assertTrue("$period s at $second, $left left", delay in 1_000L..left)
                }
            }
        }
    }

    @Test
    fun theCodesAreDrawnAgainUntilTheMinuteIsOver() {
        for (second in 0 until 30) {
            // Every alarm on time, the earliest it can come
            var shown = 0L
            while (CallVerifyTimes.redraws(minute - shown)) {
                shown += CallVerifyTimes.alarmDelayMs(30, start + second + shown / 1000, minute - shown)
            }
            assertTrue("tapped at $second: $shown", shown in (minute - CallVerifyTimes.MIN_REDRAW_MS)..minute)
        }
    }

    @Test
    fun codesStartOnTheirPeriod() {
        assertEquals(start, CallVerifyTimes.startsAt(300, start + 299))
        assertEquals(start + 300, CallVerifyTimes.startsAt(300, start + 299, 1))
        assertEquals(start - 30, CallVerifyTimes.startsAt(30, start, -1))
    }

    @Test
    fun aTimeHasSecondsOnlyWhenItNeedsThem() {
        assertEquals("HH:mm", CallVerifyTimes.clockPattern(start, true))
        assertEquals("HH:mm:ss", CallVerifyTimes.clockPattern(start + 30, true))
        assertEquals("h:mm a", CallVerifyTimes.clockPattern(start, false))
        assertEquals("h:mm:ss a", CallVerifyTimes.clockPattern(start + 30, false))
    }
}
