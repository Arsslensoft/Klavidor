package com.arsslensoft.klavidor.callverify

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import androidx.biometric.BiometricManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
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
 * - Default auth mode (`instantReveal == false`):
 *   secrets are encrypted under a random 256-bit DEK wrapped separately to:
 *   1. `KEY_ALIAS_BIO` — StrongBox-preferred RSA-2048 OAEP key with per-operation
 *      (`timeout = 0` / `-1`) strong biometric authentication (`BiometricPrompt.CryptoObject`),
 *      invalidated whenever biometric enrollment changes.
 *   2. `KEY_ALIAS_CRED` — RSA-2048 OAEP key requiring `AUTH_DEVICE_CREDENTIAL`
 *      for PIN/passcode fallback on devices without strong biometrics (or after
 *      biometric enrollment invalidates `KEY_ALIAS_BIO`). Android 11+ authorizes
 *      each operation through `BiometricPrompt.CryptoObject`; Android 7-10 allow
 *      only a time window, kept at 5 seconds.
 * - Opt-in instant reveal mode (`instantReveal == true`):
 *   secrets are encrypted under a separate AES-256-GCM Keystore key
 *   (`KEY_ALIAS_INSTANT`), deleted immediately whenever instant reveal is turned off.
 * - Non-secret index (`active.index.json`):
 *   sealed under a dedicated AES-256-GCM Keystore key (`KEY_ALIAS_INDEX`) so
 *   Safe Code names and vault name are never stored in cleartext on disk.
 */
object CallVerifyStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val LEGACY_KEY_ALIAS = "com.arsslensoft.klavidor.callverify.aes.v1"
    private const val LEGACY_AUTH_ALIAS = "com.arsslensoft.klavidor.callverify.auth.v1"
    private const val KEY_ALIAS_BIO = "com.arsslensoft.klavidor.callverify.bio.v1"
    // The first PIN key, with a time window on every version: only deleted now
    private const val LEGACY_CRED_ALIAS = "com.arsslensoft.klavidor.callverify.cred.v1"
    private const val KEY_ALIAS_CRED = "com.arsslensoft.klavidor.callverify.cred.v2"
    private const val KEY_ALIAS_INSTANT = "com.arsslensoft.klavidor.callverify.instant.v1"
    private const val KEY_ALIAS_INDEX = "com.arsslensoft.klavidor.callverify.index.v1"

    private const val DIR_NAME = "call_verify"
    private const val COPY_FILE = "active.copy"
    private const val INSTANT_COPY_FILE = "active.instant.copy"
    private const val INDEX_FILE = "active.index.json"
    private const val WIDGETS_FILE = "widgets.json"
    private const val FORMAT_VERSION = 2
    private const val INDEX_SEAL_PREFIX = "s1:"
    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128
    private const val CRED_VALIDITY_SECONDS = 5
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
    private val storeLock = Any()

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

    /**
     * Fails closed: returns true if KeyguardManager is unavailable, the keyguard is
     * locked, or the managed/work profile challenge is locked.
     */
    fun isDeviceLocked(context: Context): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager ?: return true
        return km.isKeyguardLocked || km.isDeviceLocked
    }

    private fun isDeviceSecure(context: Context): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        return km?.isDeviceSecure == true
    }

    private fun hasStrongBiometrics(context: Context): Boolean =
        BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun atomicWrite(target: File, content: String) {
        val parent = target.parentFile ?: throw IOException("Missing parent directory")
        parent.mkdirs()
        val tmp = File.createTempFile("cv_", ".tmp", parent)
        try {
            tmp.writeText(content, Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                throw IOException("Atomic rename failed for ${target.name}")
            }
        } catch (e: Exception) {
            tmp.delete()
            throw e
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

    private fun deleteAlias(alias: String): Boolean = try {
        val ks = keyStore()
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        true
    } catch (_: Exception) {
        false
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

    private fun isPrivateKeyHealthy(priv: PrivateKey): Boolean = try {
        Cipher.getInstance(RSA_TRANSFORMATION).init(Cipher.DECRYPT_MODE, priv, oaepSpec)
        true
    } catch (_: UserNotAuthenticatedException) {
        true
    } catch (_: KeyPermanentlyInvalidatedException) {
        false
    } catch (_: Exception) {
        false
    }

    private fun generateBioKeyPair(strongBox: Boolean): PublicKey {
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS_BIO,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        gen.initialize(builder.build())
        return gen.generateKeyPair().public
    }

    private fun getOrCreateBioPublicKey(): PublicKey {
        val ks = keyStore()
        val existingCert = ks.getCertificate(KEY_ALIAS_BIO)
        val existingPriv = ks.getKey(KEY_ALIAS_BIO, null) as? PrivateKey
        if (existingCert?.publicKey != null && existingPriv != null && isPrivateKeyHealthy(existingPriv)) {
            return existingCert.publicKey
        }
        deleteAlias(KEY_ALIAS_BIO)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generateBioKeyPair(strongBox = true)
            } catch (_: ProviderException) {
                // Covers StrongBoxUnavailableException as well as OEM StrongBox HAL ProviderExceptions.
                generateBioKeyPair(strongBox = false)
            }
        } else {
            generateBioKeyPair(strongBox = false)
        }
    }

    private fun getOrCreateCredPublicKey(): PublicKey {
        val ks = keyStore()
        val existingCert = ks.getCertificate(KEY_ALIAS_CRED)
        val existingPriv = ks.getKey(KEY_ALIAS_CRED, null) as? PrivateKey
        if (existingCert?.publicKey != null && existingPriv != null && isPrivateKeyHealthy(existingPriv)) {
            return existingCert.publicKey
        }
        deleteAlias(KEY_ALIAS_CRED)
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS_CRED,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Per operation: the PIN prompt authorizes the one cipher it was given
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
            // Before Android 11 a key cannot be bound to a PIN prompt's CryptoObject, and
            // ConfirmDeviceCredential returns no cipher: a short time window is the only way
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(CRED_VALIDITY_SECONDS)
        }
        gen.initialize(builder.build())
        return gen.generateKeyPair().public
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

    private fun wrapDek(pub: PublicKey, dek: ByteArray): String {
        val rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION)
        rsaCipher.init(Cipher.ENCRYPT_MODE, pub, oaepSpec)
        return Base64.encodeToString(rsaCipher.doFinal(dek), Base64.NO_WRAP)
    }

    private fun sealWithAuthKeys(context: Context, plainText: String, locked: Boolean): String {
        val useBio = hasStrongBiometrics(context)
        val useCred = isDeviceSecure(context)
        fun encryptOnce(): String {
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
                val env = JSONObject()
                    .put("v", FORMAT_VERSION)
                    .put("mode", "auth")
                    .put("iv", Base64.encodeToString(aesCipher.iv, Base64.NO_WRAP))
                    .put("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
                if (useBio) {
                    env.put("wkBio", wrapDek(getOrCreateBioPublicKey(), dek))
                }
                if (useCred) {
                    env.put("wkCred", wrapDek(getOrCreateCredPublicKey(), dek))
                }
                if (!env.has("wkBio") && !env.has("wkCred")) {
                    throw IllegalStateException("No auth key available")
                }
                return env.toString()
            } finally {
                dek.fill(0)
            }
        }
        return runCatching { encryptOnce() }
            .recoverCatching { encryptOnce() }
            .getOrElse { failure ->
                if (locked) throw failure
                if (useBio) deleteAlias(KEY_ALIAS_BIO)
                if (useCred) deleteAlias(KEY_ALIAS_CRED)
                encryptOnce()
            }
    }

    /**
     * Prepares a `BiometricPrompt.CryptoObject` RSA decrypt cipher for `KEY_ALIAS_BIO`
     * when the active auth copy has a biometric-wrapped DEK and the key is valid.
     * Returns null if biometric unwrap is unavailable or invalidated (caller falls
     * back to device credential).
     */
    fun prepareBioDecrypter(context: Context): Cipher? = prepareDecrypter(context, "wkBio", KEY_ALIAS_BIO)

    /**
     * The same for `KEY_ALIAS_CRED`, for a device-credential prompt on Android 11+.
     * Returns null when the active auth copy has no usable PIN-wrapped DEK.
     */
    fun prepareCredDecrypter(context: Context): Cipher? = prepareDecrypter(context, "wkCred", KEY_ALIAS_CRED)

    private fun prepareDecrypter(context: Context, wrappedKeyField: String, alias: String): Cipher? = synchronized(storeLock) {
        val file = File(dir(context), COPY_FILE)
        if (!file.isFile) return null
        return try {
            val env = JSONObject(file.readText(Charsets.UTF_8))
            if (env.optInt("v") != FORMAT_VERSION || env.optString(wrappedKeyField, "").isEmpty()) return null
            val priv = keyStore().getKey(alias, null) as? PrivateKey ?: return null
            Cipher.getInstance(RSA_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, priv, oaepSpec)
            }
        } catch (_: Exception) {
            null
        }
    }

    /** True when `active.copy` holds a device-credential fallback wrapped DEK (`wkCred`). */
    fun hasCredFallback(context: Context): Boolean = synchronized(storeLock) {
        val file = File(dir(context), COPY_FILE)
        if (!file.isFile) return false
        return try {
            val env = JSONObject(file.readText(Charsets.UTF_8))
            env.optInt("v") == FORMAT_VERSION && env.optString("wkCred", "").isNotEmpty()
        } catch (_: Exception) {
            false
        }
    }

    private fun decryptEnvelopeWithCipher(env: JSONObject, wrappedKeyField: String, rsaCipher: Cipher): ByteArray? {
        val wkB64 = env.optString(wrappedKeyField, "")
        if (wkB64.isEmpty()) return null
        val wk = Base64.decode(wkB64, Base64.DEFAULT)
        val iv = Base64.decode(env.getString("iv"), Base64.DEFAULT)
        val ct = Base64.decode(env.getString("ct"), Base64.DEFAULT)
        val dek = rsaCipher.doFinal(wk)
        return try {
            val aesCipher = Cipher.getInstance("AES/GCM/NoPadding")
            aesCipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(dek, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            aesCipher.doFinal(ct)
        } finally {
            dek.fill(0)
        }
    }

    private fun parseSecretsJson(plain: ByteArray): List<SecretEntry>? {
        val text = try {
            String(plain, Charsets.UTF_8)
        } finally {
            plain.fill(0)
        }
        val obj = JSONObject(text)
        if (obj.optInt("v") != 1) return null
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
        return out
    }

    /**
     * Encrypts and stores [copyJson] alongside the Keystore-sealed non-secret [indexJson].
     */
    fun write(context: Context, copyJson: String, indexJson: String, instantReveal: Boolean): Boolean = synchronized(storeLock) {
        return try {
            val locked = isDeviceLocked(context)
            val root = dir(context)
            deleteAlias(LEGACY_KEY_ALIAS)
            deleteAlias(LEGACY_AUTH_ALIAS)
            deleteAlias(LEGACY_CRED_ALIAS)

            val sealedIndex = sealWithAes(KEY_ALIAS_INDEX, indexJson, locked, requireUnlocked = false)

            if (instantReveal) {
                val sealedInstant = sealWithAes(KEY_ALIAS_INSTANT, copyJson, locked, requireUnlocked = true)
                atomicWrite(File(root, INSTANT_COPY_FILE), sealedInstant)
                atomicWrite(File(root, INDEX_FILE), sealedIndex)
                File(root, COPY_FILE).delete()
                deleteAlias(KEY_ALIAS_BIO)
                deleteAlias(KEY_ALIAS_CRED)
            } else {
                // Immediately wipe any instant-mode copy and key when switching back to auth mode.
                // Fail the write if instant artifacts cannot be removed so CallVerifyHost retries.
                val instantFile = File(root, INSTANT_COPY_FILE)
                val instantFileGone = !instantFile.exists() || instantFile.delete()
                val instantKeyGone = deleteAlias(KEY_ALIAS_INSTANT)
                if (!instantFileGone || !instantKeyGone) {
                    return false
                }

                if (hasStrongBiometrics(context) || isDeviceSecure(context)) {
                    val sealedAuth = sealWithAuthKeys(context, copyJson, locked)
                    atomicWrite(File(root, COPY_FILE), sealedAuth)
                } else {
                    // Never persist unauthenticated secrets when the phone has no screen lock.
                    File(root, COPY_FILE).delete()
                    deleteAlias(KEY_ALIAS_BIO)
                    deleteAlias(KEY_ALIAS_CRED)
                }
                atomicWrite(File(root, INDEX_FILE), sealedIndex)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    /** Reads the Keystore-sealed non-secret index, or null if disabled/unreadable/unsealed. */
    fun readIndex(context: Context): Index? = synchronized(storeLock) {
        val file = File(dir(context), INDEX_FILE)
        if (!file.isFile) return null
        return try {
            val raw = file.readText(Charsets.UTF_8)
            if (!raw.startsWith(INDEX_SEAL_PREFIX)) return null
            val bytes = openWithAes(KEY_ALIAS_INDEX, raw) ?: return null
            val jsonText = try {
                String(bytes, Charsets.UTF_8)
            } finally {
                bytes.fill(0)
            }
            val obj = JSONObject(jsonText)
            if (obj.optInt("v") != 1) return null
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
     * - If [authorizedBioCipher] is provided, unwraps `wkBio` with that
     *   `BiometricPrompt.CryptoObject`-authorized cipher.
     * - Else if [authorizedCredCipher] is provided (Android 11+), unwraps `wkCred`
     *   with it.
     * - Else if [allowInstant] is true and `active.instant.copy` exists while
     *   the device is unlocked, decrypts `active.instant.copy`.
     * - Else, on Android 7-10, unwraps `wkCred` using `KEY_ALIAS_CRED` (requires OS
     *   device credential authentication within 5 seconds).
     *
     * Caller MUST invoke [SecretEntry.wipe] on every returned entry once done.
     */
    fun readSecrets(
        context: Context,
        allowInstant: Boolean,
        authorizedBioCipher: Cipher? = null,
        authorizedCredCipher: Cipher? = null,
    ): List<SecretEntry>? = synchronized(storeLock) {
        val root = dir(context)
        return try {
            val instantFile = File(root, INSTANT_COPY_FILE)
            val authFile = File(root, COPY_FILE)
            val plain = when {
                authorizedBioCipher != null && authFile.isFile -> {
                    val env = JSONObject(authFile.readText(Charsets.UTF_8))
                    if (env.optInt("v") != FORMAT_VERSION) return null
                    decryptEnvelopeWithCipher(env, "wkBio", authorizedBioCipher) ?: return null
                }
                authorizedCredCipher != null && authFile.isFile -> {
                    val env = JSONObject(authFile.readText(Charsets.UTF_8))
                    if (env.optInt("v") != FORMAT_VERSION) return null
                    decryptEnvelopeWithCipher(env, "wkCred", authorizedCredCipher) ?: return null
                }
                allowInstant && instantFile.isFile -> {
                    if (isDeviceLocked(context)) return null
                    openWithAes(KEY_ALIAS_INSTANT, instantFile.readText(Charsets.UTF_8)) ?: return null
                }
                authFile.isFile && Build.VERSION.SDK_INT < Build.VERSION_CODES.R -> {
                    val env = JSONObject(authFile.readText(Charsets.UTF_8))
                    if (env.optInt("v") != FORMAT_VERSION) return null
                    val priv = keyStore().getKey(KEY_ALIAS_CRED, null) as? PrivateKey ?: return null
                    val rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION).apply {
                        init(Cipher.DECRYPT_MODE, priv, oaepSpec)
                    }
                    decryptEnvelopeWithCipher(env, "wkCred", rsaCipher) ?: return null
                }
                else -> return null
            }
            parseSecretsJson(plain)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Removes the active copy only if it belongs to [vaultId] (or is unreadable).
     * Does not touch widget configuration or trigger reloads when nothing is stored
     * or when another vault owns the active copy.
     */
    fun removeVault(context: Context, vaultId: String): RemovalResult = synchronized(storeLock) {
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
     * Deletes the entire Call Verify directory and every Keystore alias, returning
     * true only when neither files nor Keystore deletion errors remain.
     */
    fun removeAll(context: Context): Boolean = synchronized(storeLock) {
        val root = File(context.noBackupFilesDir, DIR_NAME)
        val filesRemoved = if (root.exists()) root.deleteRecursively() && !root.exists() else true
        // Attempt deletion of every alias without short-circuiting so a single Keystore
        // failure cannot skip wiping subsequent active keys.
        val aliases = arrayOf(
            LEGACY_KEY_ALIAS,
            LEGACY_AUTH_ALIAS,
            LEGACY_CRED_ALIAS,
            KEY_ALIAS_BIO,
            KEY_ALIAS_CRED,
            KEY_ALIAS_INSTANT,
            KEY_ALIAS_INDEX,
        )
        var keysRemoved = true
        for (alias in aliases) {
            if (!deleteAlias(alias)) keysRemoved = false
        }
        return filesRemoved && keysRemoved
    }

    // ─── Per-widget pinning configuration (non-secret ids only) ────────────────

    fun readWidgetConfig(context: Context, appWidgetId: Int): WidgetConfig? = synchronized(storeLock) {
        readAllWidgetConfigs(context)[appWidgetId]
    }

    fun saveWidgetConfig(context: Context, appWidgetId: Int, config: WidgetConfig) = synchronized(storeLock) {
        val map = readAllWidgetConfigs(context).toMutableMap()
        map[appWidgetId] = config
        writeAllWidgetConfigs(context, map)
    }

    fun deleteWidgetConfigs(context: Context, appWidgetIds: IntArray) = synchronized(storeLock) {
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
