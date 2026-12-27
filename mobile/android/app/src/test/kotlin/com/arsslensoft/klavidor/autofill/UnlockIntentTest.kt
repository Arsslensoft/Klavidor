package com.arsslensoft.klavidor.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The fill screen's PendingIntent is mutable, so its intent sets every extra the screen reads: an extra
 * left out could be added by whoever sends it. Read from the source: an Intent needs a device.
 */
class UnlockIntentTest {
    @Test
    fun theIntentSetsEveryExtraTheScreenHas() {
        val source = File("src/main/kotlin/com/arsslensoft/klavidor/autofill/AutofillUnlockActivity.kt").readText()
        val declared = Regex("""const val (EXTRA_\w+)""").findAll(source).map { it.groupValues[1] }.toSet()
        val builder = source.substringAfter("private fun unlockIntent(").substringBefore("fun intent(")
        val set = Regex("""put(?:ParcelableArrayList)?Extra\((EXTRA_\w+)""").findAll(builder).map { it.groupValues[1] }.toSet()

        assertTrue("no extras found", declared.size > 5)
        assertEquals(declared, set)
        // Only the builder makes the intent
        assertEquals(1, Regex("""Intent\(context, AutofillUnlockActivity::class\.java\)""").findAll(source).count())
    }
}
