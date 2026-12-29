package com.arsslensoft.klavidor.callverify

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** `src/main`, found from wherever Gradle runs the tests. */
private fun main(): File {
    var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
    while (dir != null) {
        val main = File(dir, "src/main")
        if (File(main, "res/values").isDirectory) return main
        dir = dir.parentFile
    }
    throw IllegalStateException("No src/main above ${System.getProperty("user.dir")}")
}

private fun text(path: String): String = File(main(), path).readText()

private fun names(path: String): List<String> =
    Regex("""<(?:color|bool)\s+name="([^"]+)"""").findAll(text(path)).map { it.groupValues[1] }.sorted().toList()

class CallVerifyResourcesTest {
    @Test
    fun theWidgetSetupScreenHasNoBarThatEdgeToEdgeContentWouldSlideUnder() {
        val activity = Regex("""<activity\s[^>]*CallVerifyConfigureActivity"[^>]*>""").find(text("AndroidManifest.xml"))!!.value
        assertTrue(activity, "android:theme=\"@style/CallVerifyConfigureTheme\"" in activity)
        assertTrue(
            "<style name=\"CallVerifyConfigureTheme\" parent=\"Theme.AppCompat.DayNight.NoActionBar\">" in
                text("res/values/call_verify_theme.xml"),
        )
        assertTrue("@+id/configure_root" in text("res/layout/activity_call_verify_configure.xml"))
    }

    @Test
    fun everyColourOfTheNativeScreensHasItsDarkOne() {
        assertEquals(names("res/values/call_verify_colors.xml"), names("res/values-night/call_verify_colors.xml"))
    }

    @Test
    fun theNativeScreensTakeNoColourOfTheirOwn() {
        for (screen in listOf("configure", "reveal")) {
            val layout = text("res/layout/activity_call_verify_$screen.xml")
            assertTrue(screen, !Regex("\"#[0-9A-Fa-f]{3,8}\"").containsMatchIn(layout))
        }
        val reveal = text("res/layout/activity_call_verify_reveal.xml")
        assertTrue("@color/call_verify_primary" in reveal)
        assertTrue("@drawable/call_verify_button_outline" in reveal)
    }
}
