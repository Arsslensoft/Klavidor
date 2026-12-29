package com.arsslensoft.klavidor.callverify

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class CallVerifyLanguageTest {
    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun keepsTheLanguageChosenInTheApp() {
        val file = File(folder.root, "language")
        assertNull("the phone's language until the app says", CallVerifyLanguage.read(file))
        assertTrue(CallVerifyLanguage.write(file, "fr"))
        assertEquals("fr", CallVerifyLanguage.read(file))
        assertFalse("nothing to redraw", CallVerifyLanguage.write(file, "fr"))
        assertTrue(CallVerifyLanguage.write(file, "en"))
        assertEquals("en", CallVerifyLanguage.read(file))
    }

    @Test
    fun refusesWhatIsNoLanguageCode() {
        val file = File(folder.root, "language")
        for (value in listOf(null, "", "French", "../x", "f")) assertFalse(CallVerifyLanguage.write(file, value))
        assertFalse(file.exists())
        file.writeText("not a language")
        assertNull(CallVerifyLanguage.read(file))
    }
}
