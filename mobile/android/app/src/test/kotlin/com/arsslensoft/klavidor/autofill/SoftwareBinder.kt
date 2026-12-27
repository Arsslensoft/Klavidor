package com.arsslensoft.klavidor.autofill

import org.json.JSONObject
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** The binder key in memory, as the Keystore holds it on a phone; null for a phone that has none. */
open class SoftwareBinder(var key: ByteArray? = Bound.binderKey()) : SealBinder() {
    override fun mac(data: ByteArray): ByteArray? = key?.let { secret ->
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(secret, "HmacSHA256"))
            doFinal(data)
        }
    }

    override fun ensure() {
        if (key == null) key = ByteArray(32).also(SecureRandom()::nextBytes)
    }

    override fun delete() {
        key = null
    }
}

/** test/fixtures/passkeys/bound.json: seals an independent implementation made, never regenerated. */
object Bound {
    private val root by lazy { JSONObject(fixture("passkeys/bound.json").readText()) }

    fun binderKey(): ByteArray = bytes(root.getString("binderKey"))

    fun binderId(): ByteArray = bytes(root.getString("binderId"))

    fun bytes(base64: String): ByteArray = Base64.getDecoder().decode(base64)

    /** The case named `copy`, `passkey`, `login`, `card` or `identity`. */
    fun case(name: String): JSONObject {
        val cases = root.getJSONArray("cases")
        return (0 until cases.length()).map { cases.getJSONObject(it) }.first { it.getString("name") == name }
    }

    fun file(name: String): String = case(name).getString("file")

    fun nonce(name: String): ByteArray = bytes(case(name).getString("nonce"))
}
