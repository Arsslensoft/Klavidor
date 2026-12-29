package com.arsslensoft.klavidor.callverify

import android.content.Context
import android.content.res.Configuration
import java.io.File
import java.io.IOException
import java.util.Locale

/**
 * The language chosen in the app, for the widgets, the tile and Call Verify's screens, which Android would otherwise
 * write in the phone's. Not a secret, and kept apart from the Call Verify copy, so removing that keeps it.
 */
object CallVerifyLanguage {
    private const val FILE = "call_verify_language"
    private val CODE = Regex("[a-z]{2,3}")

    fun file(context: Context): File = File(context.noBackupFilesDir, FILE)

    fun read(file: File): String? = try {
        if (file.isFile) file.readText().takeIf { CODE.matches(it) } else null
    } catch (_: IOException) {
        null
    }

    /** Stores [language], a code such as `fr`, and says whether that changed anything. */
    fun write(file: File, language: String?): Boolean {
        if (language == null || !CODE.matches(language) || language == read(file)) return false
        return try {
            file.writeText(language)
            true
        } catch (_: IOException) {
            false
        }
    }

    /** [context] with its texts in the app's language, or as it is, in the phone's, when none is stored. */
    fun localized(context: Context): Context {
        val language = read(file(context)) ?: return context
        // The language alone: a font scale of 0 leaves the person's text size as it is
        val override = Configuration().apply {
            fontScale = 0f
            setLocale(Locale.forLanguageTag(language))
        }
        return context.createConfigurationContext(override)
    }
}
