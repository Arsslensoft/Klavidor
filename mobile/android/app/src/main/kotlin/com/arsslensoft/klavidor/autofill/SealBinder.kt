package com.arsslensoft.klavidor.autofill

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.arsslensoft.klavidor.passkeys.B64
import com.arsslensoft.klavidor.passkeys.Inbox
import com.arsslensoft.klavidor.passkeys.Json
import com.arsslensoft.klavidor.passkeys.P256
import org.json.JSONObject
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** The binder key a file was sealed with is gone from this phone, so the file opens no more. */
class BinderLostException : Exception("The key this was sealed with is gone from this phone")

/**
 * The part of a seal only this phone can compute: HMAC-SHA-256 of the ephemeral point under a
 * symmetric key that never leaves it ([BoundSeal]). It asks for nobody, so sealing stays silent and
 * opening still asks what the private key asks.
 */
abstract class SealBinder {
    /** HMAC-SHA-256 of [data], or null when the phone holds no binder key. Throws when it can't say now. */
    protected abstract fun mac(data: ByteArray): ByteArray?

    /** Makes the binder key when there is none. */
    abstract fun ensure()

    /** Asks the key itself for an answer, which [id] may have kept from before. Throws when it gives none. */
    fun probe() {
        mac(ID_LABEL) ?: throw BinderLostException()
    }

    /** Deletes the binder key, so that the next [ensure] makes another. */
    abstract fun delete()

    /** Which binder key this is, in 8 bytes, or null when there is none. */
    open fun id(): ByteArray? = mac(ID_LABEL)?.copyOf(8)

    /** The binder of [ephemeral]. Throws [BinderLostException] when there is no key. */
    fun bind(ephemeral: ByteArray): ByteArray = mac(BIND_LABEL + ephemeral) ?: throw BinderLostException()

    private companion object {
        val BIND_LABEL = "kemlock-seal-binder-v1".toByteArray(Charsets.UTF_8)
        val ID_LABEL = "kemlock-seal-binder-id-v1".toByteArray(Charsets.UTF_8)
    }
}

/**
 * The phone's binder key: HMAC-SHA-256 in the Android Keystore, in StrongBox where the phone has
 * one and in the TEE otherwise, with no user authentication, so the autofill service seals with it.
 * One key serves the copy and the inboxes: what waits in an inbox outlives a change of biometrics,
 * so it is deleted only with everything sealed under it.
 */
@RequiresApi(Build.VERSION_CODES.O)
object KeystoreSealBinder : SealBinder() {
    private const val STORE = "AndroidKeyStore"
    private const val ALIAS = "kemlock_seal_binder"

    @Volatile
    private var known: ByteArray? = null

    private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

    override fun mac(data: ByteArray): ByteArray? {
        val key = keyStore().getKey(ALIAS, null) as SecretKey? ?: return null
        return Mac.getInstance("HmacSHA256").run {
            init(key)
            doFinal(data)
        }
    }

    // Asked for at every open, and the same until the key goes
    override fun id(): ByteArray? = known ?: super.id()?.also { known = it }

    @Synchronized
    override fun ensure() {
        if (keyStore().containsAlias(ALIAS)) return
        known = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generate(strongBox = true)
                return
            } catch (_: Exception) {
                // No StrongBox, or one that makes no HMAC key: the TEE
            }
        }
        generate(strongBox = false)
    }

    @Synchronized
    override fun delete() {
        known = null
        val store = keyStore()
        if (store.containsAlias(ALIAS)) store.deleteEntry(ALIAS)
    }

    private fun generate(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).setKeySize(256)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE).run {
            init(spec.build())
            generateKey()
        }
    }
}

/**
 * A seal to a P-256 key that also takes this phone's binder key, so that breaking P-256 alone
 * opens nothing of it:
 *
 * ```text
 * {"v": n, ("kind": k,) "bid": base64(8 bytes), "epk": base64(ephemeral point, 65 bytes),
 *  "nonce": base64(12 bytes), "ct": base64(AES-256-GCM ciphertext || tag)}
 * binder = HMAC-SHA-256(binder key, "kemlock-seal-binder-v1" || epk)
 * key    = HKDF-SHA-256(ikm = ECDH(ephemeral, recipient) (32 bytes) || binder (32 bytes),
 *                       salt = epk || recipient point, info = the purpose, 32 bytes)
 * bid    = HMAC-SHA-256(binder key, "kemlock-seal-binder-id-v1"), its first 8 bytes
 * ```
 *
 * `test/fixtures/passkeys/bound.json` pins it for Kotlin, Swift and Dart.
 */
@RequiresApi(Build.VERSION_CODES.O)
object BoundSeal {
    private val random = SecureRandom()

    /** The AES key; both inputs are 32 bytes, so where one ends and the other starts is fixed. */
    fun key(shared: ByteArray, binder: ByteArray, epk: ByteArray, recipient: ByteArray, purpose: String): ByteArray {
        require(shared.size == 32 && binder.size == 32) { "The secret and the binder are 32 bytes each" }
        val ikm = shared + binder
        return try {
            Inbox.hkdf(ikm, salt = epk + recipient, info = purpose.toByteArray(Charsets.UTF_8))
        } finally {
            ikm.fill(0)
        }
    }

    /** [plain] sealed to [recipient] and [binder]; the ephemeral key and the nonce are fresh unless given. */
    fun seal(
        plain: ByteArray,
        recipient: ByteArray,
        purpose: String,
        version: Int,
        binder: SealBinder,
        kind: String? = null,
        ephemeral: Pair<PrivateKey, ByteArray>? = null,
        nonce: ByteArray? = null,
    ): String {
        binder.ensure()
        val id = binder.id() ?: throw BinderLostException()
        val (ephemeralKey, epk) = ephemeral ?: P256.newKeyPair().let { it.private to P256.point(it.public) }
        val iv = nonce ?: ByteArray(12).also(random::nextBytes)
        require(iv.size == 12) { "The nonce is 12 bytes" }
        val shared = P256.sharedSecret(ephemeralKey, recipient)
        val aes = try {
            key(shared, binder.bind(epk), epk, recipient, purpose)
        } finally {
            shared.fill(0)
        }
        val ct = try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(aes, "AES"), GCMParameterSpec(128, iv))
                doFinal(plain)
            }
        } finally {
            aes.fill(0)
        }
        // Without a kind the entry is left out
        return Json.write(
            linkedMapOf("v" to version, "kind" to kind, "bid" to B64.encode(id), "epk" to B64.encode(epk), "nonce" to B64.encode(iv), "ct" to B64.encode(ct)),
        )
    }

    /**
     * Opens [envelope] with the private half of [recipient]. Throws [BinderLostException] when it was
     * sealed under a binder key this phone no longer holds.
     */
    fun open(privateKey: PrivateKey, recipient: ByteArray, envelope: String, purpose: String, version: Int, binder: SealBinder): ByteArray {
        val o = JSONObject(envelope)
        if (o.optInt("v") != version) throw UnsupportedFormatException("Envelope ${o.optInt("v")}")
        if (lost(envelope, binder)) throw BinderLostException()
        val epk = B64.decode(o.getString("epk"))
        val shared = P256.sharedSecret(privateKey, epk)
        val aes = try {
            key(shared, binder.bind(epk), epk, recipient, purpose)
        } finally {
            shared.fill(0)
        }
        return try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(aes, "AES"), GCMParameterSpec(128, B64.decode(o.getString("nonce"))))
                doFinal(B64.decode(o.getString("ct")))
            }
        } finally {
            aes.fill(0)
        }
    }

    /**
     * Whether [envelope] names a binder key that isn't the phone's; false for one from before seals
     * named any. Throws when the phone can't say now, which is no reason to drop anything.
     */
    fun lost(envelope: String, binder: SealBinder): Boolean {
        val named = JSONObject(envelope).optString("bid")
        if (named.isEmpty()) return false
        val held = binder.id() ?: return true
        return !held.contentEquals(B64.decode(named))
    }
}
