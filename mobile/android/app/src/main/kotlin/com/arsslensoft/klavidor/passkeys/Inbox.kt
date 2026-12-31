package com.arsslensoft.klavidor.passkeys

import android.os.Build
import androidx.annotation.RequiresApi
import com.arsslensoft.klavidor.autofill.BoundSeal
import com.arsslensoft.klavidor.autofill.SealBinder
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.PrivateKey
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** base64 as the app writes it: standard with padding for keys and points, url-safe without for WebAuthn ids. */
@RequiresApi(Build.VERSION_CODES.O)
object B64 {
    fun encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun decode(text: String): ByteArray = Base64.getDecoder().decode(text)

    fun url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** base64url, with or without padding, as sites write their ids and challenges. */
    fun fromUrl(text: String): ByteArray = Base64.getUrlDecoder().decode(text.trimEnd('='))
}

/**
 * A passkey as the provider seals it (lib/features/passkeys/passkey_inbox.dart's `InboxRecord`):
 * what the site registered, and its key. [credentialId] and [userHandle] are base64url without
 * padding, [privateKey] PKCS#8 DER in base64, [createdAt] epoch milliseconds, [algorithm] the
 * key's COSE algorithm: a record without it is ES256, and an ES256 record is written without it.
 */
@RequiresApi(Build.VERSION_CODES.O)
class InboxRecord(
    val credentialId: String,
    val rpId: String,
    val rpName: String?,
    val userHandle: String,
    val userName: String,
    val userDisplayName: String?,
    val privateKey: String,
    val createdAt: Long,
    val algorithm: Int = PasskeyBytes.ES256,
) {
    /** The record's JSON, keys in the order and bytes Dart's `toJson` gives. */
    fun toJson(): String = Json.write(
        linkedMapOf(
            "credentialId" to credentialId,
            "rpId" to rpId,
            "rpName" to rpName,
            "userHandle" to userHandle,
            "userName" to userName,
            "userDisplayName" to userDisplayName,
            "privateKey" to privateKey,
            "algorithm" to algorithm.takeIf { it != PasskeyBytes.ES256 },
            "createdAt" to createdAt,
        ),
    )

    // Never the key, should a record end up in a log.
    override fun toString() = "InboxRecord($credentialId, $rpId, $userName)"

    companion object {
        /** A record as [toJson] or the app wrote it; throws for one without its ids or key. */
        fun parse(json: String): InboxRecord {
            val o = JSONObject(json)
            fun text(key: String): String = o.optString(key).ifEmpty { throw IllegalArgumentException("No $key") }
            fun optional(key: String): String? = (o.opt(key) as? String)?.ifEmpty { null }
            return InboxRecord(
                credentialId = text("credentialId"),
                rpId = text("rpId"),
                rpName = optional("rpName"),
                userHandle = text("userHandle"),
                userName = optional("userName").orEmpty(),
                userDisplayName = optional("userDisplayName"),
                privateKey = text("privateKey"),
                createdAt = o.optLong("createdAt"),
                algorithm = o.optInt("algorithm", PasskeyBytes.ES256),
            )
        }
    }
}

/**
 * The inbox a passkey made while its vault is locked waits in, until the app opens it with the
 * vault's inbox key (lib/features/passkeys/passkey_inbox.dart). One file per passkey, sealed to
 * that key and to the phone's binder key ([BoundSeal]):
 *
 * ```text
 * {"v": 2, "bid": …, "epk": …, "nonce": …, "ct": …}
 * info = "kemlock-passkey-inbox-v2"
 * plaintext = the record's JSON, see [InboxRecord]
 * ```
 */
@RequiresApi(Build.VERSION_CODES.O)
object Inbox {
    const val INFO = "kemlock-passkey-inbox-v2"
    const val VERSION = 2

    /** HKDF-SHA-256 (RFC 5869) of [ikm]. */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val prk = hmac(salt, ikm)
        val out = ByteArrayOutputStream()
        var block = ByteArray(0)
        var i = 1
        while (out.size() < length) {
            block = hmac(prk, block + info + byteArrayOf(i.toByte()))
            out.write(block)
            i++
        }
        return out.toByteArray().copyOf(length)
    }

    /**
     * [record] sealed to the inbox key whose public point is [recipient] and to [binder], as the inbox
     * file's JSON. The ephemeral key (its private half and point) and the nonce are fresh unless given,
     * as the fixtures give them.
     */
    fun seal(
        record: InboxRecord,
        recipient: ByteArray,
        binder: SealBinder,
        ephemeral: Pair<PrivateKey, ByteArray>? = null,
        nonce: ByteArray? = null,
    ): String = BoundSeal.seal(record.toJson().toByteArray(Charsets.UTF_8), recipient, INFO, VERSION, binder, ephemeral = ephemeral, nonce = nonce)

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        // RFC 5869: no salt is a hash length of zeros, which HMAC gives an empty key anyway
        init(SecretKeySpec(if (key.isEmpty()) ByteArray(32) else key, "HmacSHA256"))
        doFinal(data)
    }
}
