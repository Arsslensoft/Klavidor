package com.arsslensoft.klavidor.autofill

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Seals the files that name accounts: the indexes and their plain picks. Suggestions read them with no prompt, so this
 * is no second lock on the vault: a copy of the files names nothing.
 */
internal interface IndexSeal {
    fun seal(text: String): String

    /** What [seal] returned, or text an earlier version wrote in the clear. Throws when it can't be opened. */
    fun open(stored: String): String

    /** Whether [stored] is sealed already: text an earlier version wrote in the clear isn't. */
    fun isSealed(stored: String): Boolean = true

    fun delete() {}

    /** Leaves the text as it is, for the unit tests: they run without a Keystore. */
    object Clear : IndexSeal {
        override fun seal(text: String): String = text

        override fun open(stored: String): String = stored
    }
}

/**
 * AES-256-GCM under the key [key] gives. A key the phone's Keystore stopped taking, as one can after a system update,
 * would leave the index as it was for good, so it is made again: what was sealed under it reads as nothing, and the
 * app writes each vault's index again when the vault is opened.
 */
@RequiresApi(Build.VERSION_CODES.O)
internal abstract class AesIndexSeal(private val locked: () -> Boolean) : IndexSeal {
    /** The key, made first when [create] and there is none. */
    protected abstract fun key(create: Boolean): SecretKey

    override fun seal(text: String): String = runCatching { encrypt(text) }
        // Once more, for a Keystore that was only busy
        .recoverCatching { encrypt(text) }
        .getOrElse { failure ->
            // A locked phone refuses a key that is as good as ever
            if (locked()) throw failure
            delete()
            encrypt(text)
        }

    private fun encrypt(text: String): String {
        val cipher = Cipher.getInstance(GCM).apply { init(Cipher.ENCRYPT_MODE, key(create = true)) }
        return PREFIX + Base64.getEncoder().encodeToString(cipher.iv + cipher.doFinal(text.toByteArray()))
    }

    override fun open(stored: String): String {
        if (!isSealed(stored)) return stored
        val sealed = Base64.getDecoder().decode(stored.substring(PREFIX.length))
        val cipher = Cipher.getInstance(GCM).apply {
            init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(TAG_BITS, sealed.copyOfRange(0, IV_LENGTH)))
        }
        return String(cipher.doFinal(sealed, IV_LENGTH, sealed.size - IV_LENGTH))
    }

    override fun isSealed(stored: String): Boolean = stored.startsWith(PREFIX)

    private companion object {
        const val PREFIX = "s1:"
        const val GCM = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
        const val TAG_BITS = 128
    }
}

/**
 * An AES-256-GCM key that stays in the Android Keystore and, from Android 15, works only while the phone is unlocked;
 * earlier releases refuse such a key on phones they were unlocked by face or a trusted device.
 */
@RequiresApi(Build.VERSION_CODES.O)
internal class KeystoreIndexSeal(locked: () -> Boolean) : AesIndexSeal(locked) {
    override fun delete() {
        val store = keyStore()
        if (store.containsAlias(ALIAS)) store.deleteEntry(ALIAS)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

    override fun key(create: Boolean): SecretKey = synchronized(Companion) { held(create) ?: error("No index key") }

    private fun held(create: Boolean): SecretKey? {
        (keyStore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) spec.setUnlockedDeviceRequired(true)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
            init(spec.build())
            generateKey()
        }
    }

    private companion object {
        const val STORE = "AndroidKeyStore"
        const val ALIAS = "kemlock_autofill_index"
    }
}
