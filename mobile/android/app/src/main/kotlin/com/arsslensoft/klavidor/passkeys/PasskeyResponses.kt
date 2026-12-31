package com.arsslensoft.klavidor.passkeys

import android.os.Build
import androidx.annotation.RequiresApi
import com.arsslensoft.klavidor.autofill.PasskeyEntry
import java.security.SecureRandom

/**
 * What the provider answers, as androidx.credentials hands it on: WebAuthn's
 * `RegistrationResponseJSON` for a new passkey and `AuthenticationResponseJSON` for a sign-in,
 * binary fields in base64url. The client data names the [origin] the caller check gave: a
 * trusted browser's site, or an app's `android:apk-key-hash:`. A browser that hands over the hash
 * of its own client data is signed for that hash, and puts its client data in place of this one;
 * an app is always signed for the client data made here.
 */
@RequiresApi(Build.VERSION_CODES.O)
object PasskeyResponses {
    private val random = SecureRandom()

    /** How the origin of an Android app starts ([CallerCheck.appOrigin]); a website's never does. */
    private const val APP_ORIGIN = "android:apk-key-hash:"

    /** A new passkey: the record the vault takes in, and the response the site gets. */
    class Created(val record: InboxRecord, val json: String)

    /** 16 random bytes. */
    fun newCredentialId(): ByteArray = ByteArray(16).also(random::nextBytes)

    fun clientDataJson(type: String, challenge: ByteArray, origin: String): String =
        Json.write(linkedMapOf("type" to type, "challenge" to B64.url(challenge), "origin" to origin, "crossOrigin" to false))

    /**
     * A new passkey for [options] at [rpId], of the kind [CreationOptions.choose] gives, with
     * attestation `none`. [key], of that kind, is for tests; it is made here otherwise.
     */
    fun create(
        options: CreationOptions,
        rpId: String,
        origin: String,
        createdAt: Long,
        mlDsa: Boolean = makesMlDsa(),
        key: PasskeyKey? = null,
        credentialId: ByteArray = newCredentialId(),
    ): Created {
        val algorithm = requireNotNull(options.choose(mlDsa)) { "The site takes no kind of passkey Klavidor makes" }
        require(key == null || key.algorithm == algorithm) { "The key isn't of the chosen kind" }
        val made = key ?: newPasskeyKey(algorithm)
        val json: String
        val record: InboxRecord
        try {
            val authData = PasskeyBytes.registrationAuthData(rpId, credentialId, made.coseKey())
            val id = B64.url(credentialId)
            json = Json.write(
                linkedMapOf(
                    "id" to id,
                    "rawId" to id,
                    "type" to "public-key",
                    "authenticatorAttachment" to "platform",
                    "response" to linkedMapOf(
                        "clientDataJSON" to B64.url(clientDataJson("webauthn.create", options.challenge, origin).toByteArray(Charsets.UTF_8)),
                        "attestationObject" to B64.url(PasskeyBytes.attestationObject(authData)),
                        "authenticatorData" to B64.url(authData),
                        "transports" to listOf("internal"),
                        "publicKeyAlgorithm" to algorithm.cose,
                        "publicKey" to B64.url(made.spki()),
                    ),
                    "clientExtensionResults" to if (options.credProps) mapOf("credProps" to mapOf("rk" to true)) else emptyMap(),
                ),
            )
            record = InboxRecord(
                credentialId = id,
                rpId = rpId,
                rpName = options.rpName,
                userHandle = B64.url(options.userHandle),
                userName = options.userName,
                userDisplayName = options.userDisplayName,
                privateKey = made.toPkcs8().let { pkcs8 -> B64.encode(pkcs8).also { pkcs8.fill(0) } },
                createdAt = createdAt,
                algorithm = algorithm.cose,
            )
        } finally {
            // Only a key made here: one the caller gave is the caller's
            if (key == null) made.wipe()
        }
        return Created(record, json)
    }

    /**
     * A sign-in with [passkey], which has its key, for [challenge] from [origin]: the authenticator
     * data, signed with the client data's hash, or with [clientDataHash] when the browser gave one.
     * An app's hash is never signed: any app can put one in its request, and a signature over it
     * would vouch for client data Klavidor never saw, with whatever origin the app wrote there.
     */
    fun assertion(passkey: PasskeyEntry, challenge: ByteArray, origin: String, clientDataHash: ByteArray?): String {
        val authData = PasskeyBytes.assertionAuthData(passkey.rpId)
        val clientData = clientDataJson("webauthn.get", challenge, origin).toByteArray(Charsets.UTF_8)
        val browsersHash = clientDataHash?.takeIf { !origin.startsWith(APP_ORIGIN) }
        val pkcs8 = B64.decode(passkey.privateKey ?: throw IllegalArgumentException("No key"))
        var key: PasskeyKey? = null
        val signature = try {
            val read = PasskeyKey.read(pkcs8, passkey.algorithm).also { key = it }
            read.sign(PasskeyBytes.signedBytes(authData, browsersHash ?: PasskeyBytes.sha256(clientData)))
        } finally {
            pkcs8.fill(0)
            key?.wipe()
        }
        val id = B64.url(B64.fromUrl(passkey.credentialId))
        return Json.write(
            linkedMapOf(
                "id" to id,
                "rawId" to id,
                "type" to "public-key",
                "authenticatorAttachment" to "platform",
                "response" to linkedMapOf(
                    "clientDataJSON" to B64.url(clientData),
                    "authenticatorData" to B64.url(authData),
                    "signature" to B64.url(signature),
                    "userHandle" to B64.url(B64.fromUrl(passkey.userHandle)),
                ),
                "clientExtensionResults" to emptyMap<String, Any>(),
            ),
        )
    }
}
