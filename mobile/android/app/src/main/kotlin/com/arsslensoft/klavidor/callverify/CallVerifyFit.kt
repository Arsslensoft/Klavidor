package com.arsslensoft.klavidor.callverify

/**
 * What a revealed widget leaves out when its codes don't fit: half a line of digits is worse than none. The launcher
 * decides how large a 2×2 widget is and the phone how large its text, so the widget is measured rather than guessed.
 */
object CallVerifyFit {
    data class Step(val textScale: Float, val next: Boolean, val previous: Boolean)

    /** From all of it in the phone's text size down to the current code alone, which the countdown keeps true. */
    fun steps(fontScale: Float): List<Step> {
        val smaller = listOf(1.15f, 1f).filter { it < fontScale }
        return buildList {
            add(Step(fontScale, next = true, previous = true))
            for (scale in listOf(fontScale) + smaller) add(Step(scale, next = true, previous = false))
            add(Step(smaller.lastOrNull() ?: fontScale, next = false, previous = false))
        }
    }

    /** The first of [steps] that needs no more than [space], else the last; the first when the size isn't known. */
    fun choose(steps: List<Step>, space: Int, needs: (Step) -> Int): Step =
        if (space <= 0) steps.first() else steps.firstOrNull { needs(it) <= space } ?: steps.last()
}
