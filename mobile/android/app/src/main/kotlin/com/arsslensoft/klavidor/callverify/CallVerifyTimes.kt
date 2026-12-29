package com.arsslensoft.klavidor.callverify

/**
 * When codes start and end, and how long an instant reveal on a widget lasts. Plain arithmetic, tested on the JVM.
 *
 * A widget is a picture the launcher keeps: nothing of the app runs when a code expires, and the alarm that redraws it
 * is inexact (it may come late by three quarters of its delay), since an exact one needs a permission the app doesn't
 * ask for. So nothing on the widget depends on the alarm to stay true:
 * - each code is written with the time it is good until or from ("Until 14:35", "From 14:35"), never as just the
 *   current one, next to a countdown the launcher runs by itself;
 * - the next code is shown too when the current one can expire while still on screen;
 * - the alarm is asked for early enough that even a late one comes before the minute is over and before the last code
 *   shown expires. When it comes sooner it draws the codes of then and asks again, until the minute is nearly over.
 */
object CallVerifyTimes {
    /** How long an instant reveal stays on a widget. */
    const val REVEAL_MS = 60_000L

    /** With no more than this left, the reveal is over rather than drawn again. */
    const val MIN_REDRAW_MS = 5_000L

    /** The system puts an alarm asked for sooner than its shortest delay off to that. */
    private const val SLACK_MS = 10_000L

    /** The latest an inexact alarm asked for after [delayMs] comes, the phone being awake. */
    fun latestAlarmMs(delayMs: Long): Long = delayMs * 7 / 4

    /** When the code [offset] periods from the one of [nowSec] starts, in Unix seconds. */
    fun startsAt(period: Int, nowSec: Long, offset: Int = 0): Long = SafeCodeOtp.counter(period, nowSec, offset) * period

    /** Whether the current code can expire before the [leftMs] still to show are over. */
    fun showNext(period: Int, nowSec: Long, leftMs: Long): Boolean =
        SafeCodeOtp.secondsRemaining(period, nowSec) * 1000L < leftMs + SLACK_MS

    /** How long the codes shown at [nowSec] stay good: to the end of the current one, or of the next. */
    fun coveredMs(period: Int, nowSec: Long, leftMs: Long): Long {
        val next = if (showNext(period, nowSec, leftMs)) period else 0
        return (SafeCodeOtp.secondsRemaining(period, nowSec) + next) * 1000L
    }

    /** The delay to ask the alarm for, so that a late one still comes in time. */
    fun alarmDelayMs(period: Int, nowSec: Long, leftMs: Long): Long =
        minOf(leftMs, coveredMs(period, nowSec, leftMs)) * 4 / 7

    fun redraws(leftMs: Long): Boolean = leftMs > MIN_REDRAW_MS

    /** The time of day a code starts or ends at, with its seconds when it isn't on a whole minute. */
    fun clockPattern(epochSec: Long, use24Hour: Boolean): String {
        val seconds = if (Math.floorMod(epochSec, 60L) == 0L) "" else ":ss"
        return if (use24Hour) "HH:mm$seconds" else "h:mm$seconds a"
    }
}
