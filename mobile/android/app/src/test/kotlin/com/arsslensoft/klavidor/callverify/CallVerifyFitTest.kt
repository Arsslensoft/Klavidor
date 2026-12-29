package com.arsslensoft.klavidor.callverify

import org.junit.Assert.assertEquals
import org.junit.Test

class CallVerifyFitTest {
    private val large = CallVerifyFit.steps(fontScale = 1.3f)

    /** The step taken in a widget [space] high, when each takes the height [needs] gives. */
    private fun taken(space: Int, needs: (CallVerifyFit.Step) -> Int) = CallVerifyFit.choose(large, space, needs)

    private fun height(step: CallVerifyFit.Step): Int =
        ((100 + (if (step.next) 60 else 0) + (if (step.previous) 30 else 0)) * step.textScale).toInt()

    @Test
    fun showsEverythingInTheChosenTextSizeWhereThereIsRoom() {
        assertEquals(CallVerifyFit.Step(1.3f, next = true, previous = true), taken(250, ::height))
    }

    @Test
    fun givesUpThePreviousCodeFirstAndTheNextOneLast() {
        assertEquals(CallVerifyFit.Step(1.3f, next = true, previous = false), taken(210, ::height))
        assertEquals(CallVerifyFit.Step(1f, next = true, previous = false), taken(170, ::height))
        assertEquals(CallVerifyFit.Step(1f, next = false, previous = false), taken(120, ::height))
    }

    @Test
    fun takesTheShortestWhenNothingFits() {
        assertEquals(CallVerifyFit.Step(1f, next = false, previous = false), taken(10, ::height))
    }

    @Test
    fun neverMakesTextLargerThanThePhoneAsksFor() {
        assertEquals(setOf(0.85f), CallVerifyFit.steps(0.85f).map { it.textScale }.toSet())
    }

    @Test
    fun measuresNothingWhenTheLauncherGivesNoSize() {
        assertEquals(large.first(), taken(0) { error("not measured") })
    }
}
