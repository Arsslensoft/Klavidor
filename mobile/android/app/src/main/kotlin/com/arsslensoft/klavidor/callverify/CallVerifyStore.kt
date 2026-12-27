package com.arsslensoft.klavidor.callverify

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * Isolated hardware-backed storage for the single opted-in vault's Safe Codes
 * (`noBackupFilesDir/call_verify/`).
 *
 * Strictly separate from the main ML-KEM vault and from `autofill.copy`. Stored
 * inside `noBackupFilesDir` so Android cloud backups never receive it.
 *
 * Key separation:
 * - Default (biometric / device-credential) mode (`instantReveal == false`):
 *   secrets are encrypted under a random 256-bit DEK wrapped by a dedicated
 *   Android Keystore RSA-2048 OAEP key pair (`KEY_ALIAS_AUTH`) whose private
 *   key requires recent OS user authentication (strong biometrics or device
 *   credential). Sealing on write uses only the public key (no prompt);
 *   unwrapping on reveal is enforced by the Android Keystore.
 * - Opt-in instant reveal mode (`instantReveal == true`):
 *   secrets are encrypted under a separate AES-256-GCM Keystore key
 *   (`KEY_ALIAS_INSTANT`), deleted immediately whenever instant reveal is
 *   turned off.
 * - Non-secret index (`active.index.json`):
 *   sealed under a dedicated AES-256-GCM Keystore key (`KEY_ALIAS_INDEX`) so
 *   Safe Code names and vault name are never stored in cleartext on disk.
 */
object CallVerifyStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val LEGACY_KEY_ALIAS = "com.arsslensoft.klavidor.callverify.aes.v1"
    private const val KEY_ALIAS_AUTH = "com.arsslensoft.klavidor.callverify.auth.v1"
    private const val KEY_ALIAS_INSTANT = "com.arsslensoft.klavidor.callverify.instant.v1"
    private const val KEY_ALIAS_INDEX = "com.arsslensoft.klavidor.callverify.index.v1"

    private const val DIR_NAME = "call_verify"
    private const val COPY_FILE = "active.copy"
    private const val INSTANT_COPY_FILE = "active.instant.copy"
    private const val INDEX_FILE = "active.index.json"
    private const val WIDGETS_FILE = "widgets.json"
    private const val FORMAT_VERSION = 1
    private const val INDEX_SEAL_PREFIX = "s1:"
    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128
    private const val AUTH_VALIDITY_SECONDS = 15
    private const val MIN_PERIOD = 15
    private const val MAX_PERIOD = 86_400

    private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private val oaepSpec = OAEPParameterSpec(
        "SHA-256",
        "MGF1",
        MGF1ParameterSpec.SHA1,
        PSource.PSpecified.DEFAULT,
    )

    private val random = SecureRandom()

    data class IndexEntry(
        val id: String,
        val name: String,
        val period: Int,
        val wordlist: String,
    )

    data class Index(
        val vaultId: String,
        val vaultName: String,
        val instantReveal: Boolean,
        val entries: List<IndexEntry>,
    )

    data class SecretEntry(
        val id: String,
        val name: String,
        val key: ByteArray,
        val period: Int,
        val wordlist: String,
    ) {
        fun wipe() {
            key.fill(0)
        }
    }

    data class WidgetConfig(
        val pinnedIds: List<String>,
        val largeSingle: Boolean = true,
    )

    data class RemovalResult(
        val removed: Boolean,
        val ok: Boolean,
    )

    private fun dir(context: Context): File = File(context.noBackupFilesDir, DIR_NAME).apply { mkdirs() }

    private fun isDeviceLocked(context: Context): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        return km?.isKeyguardLocked == true
    }

    private fun isDeviceSecure(context: Context): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        return km?.isDeviceSecure == true
    }

    private fun atomicWrite(target: File, content: String) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeText(content, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(content, Charsets.UTF_8)
            tmp.delete()
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

    private fun deleteAlias(alias: String) {
        try {
            val ks = keyStore()
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        } catch (_: Exception) {
            // Best-effort cleanup
        }
    }

    private fun getOrCreateAesKey(alias: String, requireUnlocked: Boolean): SecretKey {
        val ks = keyStore()
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        // Only require unlocked device on the secret instant key (Android 15+); the non-secret
        // index key must stay readable during locked-screen widget auto-hide/refresh callbacks.
        if (requireUnlocked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            builder.setUnlockedDeviceRequired(true)
        }
        gen.init(builder.build())
        return gen.generateKey()
    }

    private fun isAuthPrivateKeyValid(priv: PrivateKey): Boolean {
        return try {
            Cipher.getInstance(RSA_TRANSFORMATION).init(Cipher.DECRYPT_MODE, priv, oaepSpec)
            true
        } catch (_: UserNotAuthenticatedException) {
            // Key is healthy and actively enforcing OS user authentication.
            true
        } catch (_: KeyPermanentlyInvalidatedException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    private fun getOrCreateAuthPublicKey(): PublicKey {
        val ks = keyStore()
        val existingCert = ks.getCertificate(KEY_ALIAS_AUTH)
        val existingPriv = ks.getKey(KEY_ALIAS_AUTH, null) as? PrivateKey
        if (existingCert?.publicKey != null && existingPriv != null && isAuthPrivateKeyValid(existingPriv)) {
            return existingCert.publicKey
        }
        deleteAlias(KEY_ALIAS_AUTH)
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS_AUTH,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                AUTH_VALIDITY_SECONDS,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(AUTH_VALIDITY_SECONDS)
        }
        gen.initialize(builder.build())
        return gen.generateKeyPair().public
    }

    private fun getAuthPrivateKey(): PrivateKey? {
        val ks = keyStore()
        return ks.getKey(KEY_ALIAS_AUTH, null) as? PrivateKey
    }

    private fun sealWithAes(alias: String, plainText: String, locked: Boolean, requireUnlocked: Boolean): String {
        fun encryptOnce(): String {
            val key = getOrCreateAesKey(alias, requireUnlocked = requireUnlocked)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val plain = plainText.toByteArray(Charsets.UTF_8)
            val ct = try {
                cipher.doFinal(plain)
            } finally {
                plain.fill(0)
            }
            return INDEX_SEAL_PREFIX + Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
        }
        return runCatching { encryptOnce() }
            .recoverCatching { encryptOnce() }
            .getOrElse { failure ->
                if (locked) throw failure
                deleteAlias(alias)
                encryptOnce()
            }
    }

    private fun openWithAes(alias: String, stored: String): ByteArray? {
        if (!stored.startsWith(INDEX_SEAL_PREFIX)) return null
        val sealed = Base64.decode(stored.substring(INDEX_SEAL_PREFIX.length), Base64.DEFAULT)
        if (sealed.size <= GCM_IV_LENGTH) return null
        val key = keyStore().getKey(alias, null) as? SecretKey ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(GCM_TAG_BITS, sealed.copyOfRange(0, GCM_IV_LENGTH)),
        )
        return cipher.doFinal(sealed, GCM_IV_LENGTH, sealed.size - GCM_IV_LENGTH)
    }

    private fun sealWithAuthKey(plainText: String, locked: Boolean): String {
        fun encryptOnce(): String {
            val pub = getOrCreateAuthPublicKey()
            val dek = ByteArray(32).also { random.nextBytes(it) }
            try {
                val aesCipher = Cipher.getInstance("AES/GCM/NoPadding")
                aesCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(dek, "AES"))
                val plain = plainText.toByteArray(Charsets.UTF_8)
                val ct = try {
                    aesCipher.doFinal(plain)
                } finally {
                    plain.fill(0)
                }
                val rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION)
                rsaCipher.init(Cipher.ENCRYPT_MODE, pub, oaepSpec)
                val wrappedKey = rsaCipher.doFinal(dek)
                return JSONObject()
                    .put("v", FORMAT_VERSION)
                    .put("mode", "auth")
                    .put("wk", Base64.encodeToString(wrappedKey, Base64.NO_WRAP))
                    .put("iv", Base64.encodeToString(aesCipher.iv, Base64.NO_WRAP))
                    .put("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
                    .toString()
            } finally {
                dek.fill(0)
            }
        }
        return runCatching { encryptOnce() }
            .recoverCatching { encryptOnce() }
            .getOrElse { failure ->
                if (locked) throw failure
                deleteAlias(KEY_ALIAS_AUTH)
                encryptOnce()
            }
    }

    private fun openWithAuthKey(envelopeText: String): ByteArray? {
        val env = JSONObject(envelopeText)
        if (env.optInt("v") != FORMAT_VERSION || env.optString("mode") != "auth") return null
        val wk = Base64.decode(env.getString("wk"), Base64.DEFAULT)
        val iv = Base64.decode(env.getString("iv"), Base64.DEFAULT)
        val ct = Base64.decode(env.getString("ct"), Base64.DEFAULT)
        val priv = getAuthPrivateKey() ?: return null
        val rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION)
        rsaCipher.init(Cipher.DECRYPT_MODE, priv, oaepSpec)
        val dek = rsaCipher.doFinal(wk)
        return try {
            val aesCipher = Cipher.getInstance("AES/GCM/NoPadding")
            aesCipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(dek, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            aesCipher.doFinal(ct)
        } finally {
            dek.fill(0)
        }
    }

    /**
     * Encrypts and stores [copyJson] alongside the Keystore-sealed non-secret [indexJson].
     *
     * When [instantReveal] is false, any previous instant copy and instant key are
     * immediately deleted, and secrets are sealed only under the user-auth-required
     * Keystore RSA key (or omitted altogether if the device has no screen lock).
     */
    fun write(context: Context, copyJson: String, indexJson: String, instantReveal: Boolean): Boolean {
        return try {
            val locked = isDeviceLocked(context)
            val root = dir(context)
            deleteAlias(LEGACY_KEY_ALIAS)

            val sealedIndex = sealWithAes(KEY_ALIAS_INDEX, indexJson, locked, requireUnlocked = false)

            if (instantReveal) {
                val sealedInstant = sealWithAes(KEY_ALIAS_INSTANT, copyJson, locked, requireUnlocked = true)
                atomicWrite(File(root, INSTANT_COPY_FILE), sealedInstant)
                atomicWrite(File(root, INDEX_FILE), sealedIndex)
                File(root, COPY_FILE).delete()
                deleteAlias(KEY_ALIAS_AUTH)
            } else {
                // Immediately wipe any instant-mode copy and key when switching back to auth mode.
                File(root, INSTANT_COPY_FILE).delete()
                deleteAlias(KEY_ALIAS_INSTANT)

                if (isDeviceSecure(context)) {
                    val sealedAuth = sealWithAuthKey(copyJson, locked)
                    atomicWrite(File(root, COPY_FILE), sealedAuth)
                } else {
                    // Never persist unauthenticated secrets when the phone has no screen lock.
                    File(root, COPY_FILE).delete()
                    deleteAlias(KEY_ALIAS_AUTH)
                }
                atomicWrite(File(root, INDEX_FILE), sealedIndex)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    /** Reads the sealed non-secret index (names, ids, instantReveal flag), or null if disabled/unreadable. */
    fun readIndex(context: Context): Index? {
        val file = File(dir(context), INDEX_FILE)
        if (!file.isFile) return null
        return try {
            val raw = file.readText(Charsets.UTF_8)
            val jsonText = if (raw.startsWith(INDEX_SEAL_PREFIX)) {
                val bytes = openWithAes(KEY_ALIAS_INDEX, raw) ?: return null
                try {
                    String(bytes, Charsets.UTF_8)
                } finally {
                    bytes.fill(0)
                }
            } else {
                // Legacy unsealed index written before index sealing; still readable until next write.
                raw
            }
            val obj = JSONObject(jsonText)
            if (obj.optInt("v") != FORMAT_VERSION) return null
            val arr = obj.optJSONArray("entries") ?: JSONArray()
            val entries = ArrayList<IndexEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val e = arr.optJSONObject(i) ?: continue
                val id = e.optString("id", "")
                val name = e.optString("name", "")
                val period = e.optInt("period", 300)
                val wordlist = e.optString("wordlist", "eff_en")
                if (id.isNotEmpty() && period in MIN_PERIOD..MAX_PERIOD) {
                    entries.add(IndexEntry(id = id, name = name, period = period, wordlist = wordlist))
                }
            }
            Index(
                vaultId = obj.optString("vaultId", ""),
                vaultName = obj.optString("vaultName", ""),
                instantReveal = obj.optBoolean("instantReveal", false),
                entries = entries,
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Decrypts the sealed copy in memory and returns the list of [SecretEntry].
     *
     * When [allowInstant] is true and `active.instant.copy` exists while the device
     * is unlocked, decrypts the instant copy. Otherwise decrypts `active.copy` using
     * the OS-authentication-bound Keystore key.
     *
     * Caller MUST invoke [SecretEntry.wipe] on every returned entry once done.
     */
    fun readSecrets(context: Context, allowInstant: Boolean): List<SecretEntry>? {
        val root = dir(context)
        return try {
            val instantFile = File(root, INSTANT_COPY_FILE)
            val authFile = File(root, COPY_FILE)
            val plain = when {
                allowInstant && instantFile.isFile -> {
                    if (isDeviceLocked(context)) return null
                    openWithAes(KEY_ALIAS_INSTANT, instantFile.readText(Charsets.UTF_8)) ?: return null
                }
                authFile.isFile -> {
                    openWithAuthKey(authFile.readText(Charsets.UTF_8)) ?: return null
                }
                else -> return null
            }
            val text = try {
                String(plain, Charsets.UTF_8)
            } finally {
                plain.fill(0)
            }
            val obj = JSONObject(text)
            if (obj.optInt("v") != FORMAT_VERSION) return null
            val arr = obj.optJSONArray("entries") ?: JSONArray()
            val out = ArrayList<SecretEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val e = arr.optJSONObject(i) ?: continue
                val id = e.optString("id", "")
                val name = e.optString("name", "")
                val keyB64 = e.optString("key", "")
                val period = e.optInt("period", 300)
                val wordlist = e.optString("wordlist", "eff_en")
                if (id.isEmpty() || keyB64.isEmpty() || period !in MIN_PERIOD..MAX_PERIOD) continue
                val keyBytes = Base64.decode(keyB64, Base64.DEFAULT)
                if (keyBytes.isNotEmpty()) {
                    out.add(SecretEntry(id = id, name = name, key = keyBytes, period = period, wordlist = wordlist))
                }
            }
            out
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Removes the active copy only if it belongs to [vaultId] (or is unreadable).
     * Does not touch widget configuration or trigger reloads when nothing is stored
     * or when another vault owns the active copy.
     */
    fun removeVault(context: Context, vaultId: String): RemovalResult {
        val root = File(context.noBackupFilesDir, DIR_NAME)
        val hasAny = File(root, COPY_FILE).exists() ||
            File(root, INSTANT_COPY_FILE).exists() ||
            File(root, INDEX_FILE).exists()
        if (!hasAny) return RemovalResult(removed = false, ok = true)

        val index = readIndex(context)
        if (index != null && index.vaultId.isNotEmpty() && index.vaultId != vaultId) {
            return RemovalResult(removed = false, ok = true)
        }
        val ok = removeAll(context)
        return RemovalResult(removed = true, ok = ok)
    }

    /**
     * Deletes every Call Verify file and Keystore alias, returning true only when
     * no file remains on disk.
     */
    fun removeAll(context: Context): Boolean {
        val root = File(context.noBackupFilesDir, DIR_NAME)
        val targets = listOf(
            File(root, COPY_FILE),
            File(root, INSTANT_COPY_FILE),
            File(root, INDEX_FILE),
            File(root, WIDGETS_FILE),
        )
        targets.forEach { it.delete() }
        deleteAlias(LEGACY_KEY_ALIAS)
        deleteAlias(KEY_ALIAS_AUTH)
        deleteAlias(KEY_ALIAS_INSTANT)
        deleteAlias(KEY_ALIAS_INDEX)
        return targets.none { it.exists() }
    }

    // ─── Per-widget pinning configuration (non-secret ids only) ────────────────

    fun readWidgetConfig(context: Context, appWidgetId: Int): WidgetConfig? {
        val map = readAllWidgetConfigs(context)
        return map[appWidgetId]
    }

    fun saveWidgetConfig(context: Context, appWidgetId: Int, config: WidgetConfig) {
        val map = readAllWidgetConfigs(context).toMutableMap()
        map[appWidgetId] = config
        writeAllWidgetConfigs(context, map)
    }

    fun deleteWidgetConfigs(context: Context, appWidgetIds: IntArray) {
        val map = readAllWidgetConfigs(context).toMutableMap()
        var changed = false
        for (id in appWidgetIds) {
            if (map.remove(id) != null) changed = true
        }
        if (changed) writeAllWidgetConfigs(context, map)
    }

    private fun readAllWidgetConfigs(context: Context): Map<Int, WidgetConfig> {
        val file = File(dir(context), WIDGETS_FILE)
        if (!file.isFile) return emptyMap()
        return try {
            val obj = JSONObject(file.readText(Charsets.UTF_8))
            val out = LinkedHashMap<Int, WidgetConfig>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                val widgetId = key.toIntOrNull() ?: continue
                val entry = obj.optJSONObject(key) ?: continue
                val arr = entry.optJSONArray("pinnedIds") ?: JSONArray()
                val ids = ArrayList<String>(arr.length())
                for (i in 0 until arr.length()) {
                    val id = arr.optString(i, "")
                    if (id.isNotEmpty()) ids.add(id)
                }
                out[widgetId] = WidgetConfig(pinnedIds = ids, largeSingle = entry.optBoolean("largeSingle", true))
            }
            out
        } catch (_: Exception) {
            emptyMap()
        }
    }

    private fun writeAllWidgetConfigs(context: Context, map: Map<Int, WidgetConfig>) {
        val root = JSONObject()
        for ((widgetId, config) in map) {
            val arr = JSONArray()
            config.pinnedIds.forEach(arr::put)
            root.put(
                widgetId.toString(),
                JSONObject()
                    .put("pinnedIds", arr)
                    .put("largeSingle", config.largeSingle),
            )
        }
        atomicWrite(File(dir(context), WIDGETS_FILE), root.toString())
    }
}
