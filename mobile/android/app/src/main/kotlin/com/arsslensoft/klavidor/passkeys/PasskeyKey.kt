package com.arsslensoft.klavidor.passkeys

import com.arsslensoft.klavidor.crypto.MlDsa
import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom

// The kinds of passkey Klavidor signs with and their keys, as Klavidor-core's
// features/passkeys/passkey_algorithm.dart has them and pinned by test/fixtures/passkeys:
// ML-DSA-87, -65 and -44 (FIPS 204; RFC 9964 for COSE, RFC 9881 for PKCS#8 and SPKI) and ES256.
//
// - A private key is PKCS#8. An ML-DSA one holds the 32-byte seed alone, 54 bytes in all.
// - An ML-DSA public key is the COSE key {1: 7, 3: alg, -1: public key}.
// - An ML-DSA signature is pure ML-DSA with an empty context over the authenticator data and the
//   client data's hash, as raw bytes. ES256 signatures are DER.

/** Whether Klavidor makes ML-DSA passkeys. It signs in with them, and makes ES256 ones only. */
const val MAKE_ML_DSA = false

/** A kind of passkey, the one Klavidor prefers first, by its COSE number. */
enum class PasskeyAlgorithm(val cose: Int) {
    ML_DSA_87(-50),
    ML_DSA_65(-49),
    ML_DSA_44(-48),
    ES256(PasskeyBytes.ES256),
    ;

    companion object {
        /** The kind COSE numbers [cose], or null for one Klavidor doesn't know. */
        fun of(cose: Int): PasskeyAlgorithm? = entries.firstOrNull { it.cose == cose }
    }
}

/**
 * Whether this phone can sign with a passkey of COSE algorithm [cose]: a kind Klavidor knows and,
 * for ML-DSA, with its native library loaded. [mlDsaAvailable] is asked about an ML-DSA one alone,
 * so an ES256 passkey never touches the library.
 */
fun canSignPasskey(cose: Int, mlDsaAvailable: () -> Boolean = { MlDsa.isAvailable }): Boolean {
    val algorithm = PasskeyAlgorithm.of(cose) ?: return false
    return algorithm == PasskeyAlgorithm.ES256 || mlDsaAvailable()
}

/** Whether to make ML-DSA passkeys: once [MAKE_ML_DSA] is on, where the library loaded. */
fun makesMlDsa(): Boolean = MAKE_ML_DSA && MlDsa.isAvailable

private const val SEED_BYTES = 32

/** A passkey's private key. [wipe] it when done. */
class PasskeyKey private constructor(
    val algorithm: PasskeyAlgorithm,
    /** ML-DSA's seed; null for ES256, whose key the platform holds. */
    private val seed: ByteArray?,
    /** ES256's key; null for ML-DSA. */
    private val p256: PrivateKey?,
    /** ES256's public point, which a new key has; one read from a record only signs. */
    private val point: ByteArray?,
) {
    private var wiped = false

    private val publicKey: ByteArray by lazy { MlDsa.publicKeyFromSeed(level(), key()) }

    private fun key(): ByteArray {
        check(!wiped) { "The passkey's key was wiped" }
        return seed!!
    }

    private fun level(): MlDsa.Level = when (algorithm) {
        PasskeyAlgorithm.ML_DSA_87 -> MlDsa.Level.L87
        PasskeyAlgorithm.ML_DSA_65 -> MlDsa.Level.L65
        PasskeyAlgorithm.ML_DSA_44 -> MlDsa.Level.L44
        PasskeyAlgorithm.ES256 -> error("ES256 has no ML-DSA level")
    }

    private fun ecPoint(): ByteArray = checkNotNull(point) { "A key read from a record only signs" }

    /** The key as the vault keeps it: PKCS#8, of ML-DSA's seed alone. */
    fun toPkcs8(): ByteArray =
        if (algorithm == PasskeyAlgorithm.ES256) P256.pkcs8(P256.scalar(p256!!), ecPoint()) else seedPrefix(algorithm) + key()

    /** The public key as the COSE key a registration's authenticator data holds. */
    fun coseKey(): ByteArray = if (algorithm == PasskeyAlgorithm.ES256) {
        PasskeyBytes.coseKey(ecPoint())
    } else {
        Cbor.map(
            listOf(
                Cbor.integer(1) to Cbor.integer(7),
                Cbor.integer(3) to Cbor.integer(algorithm.cose),
                Cbor.integer(-1) to Cbor.bytes(publicKey),
            ),
        )
    }

    /** The public key as SubjectPublicKeyInfo DER, as `getPublicKey()` hands it to a site. */
    fun spki(): ByteArray = if (algorithm == PasskeyAlgorithm.ES256) {
        P256.spki(ecPoint())
    } else {
        der(0x30, algorithmIdentifier(algorithm) + der(0x03, byteArrayOf(0) + publicKey))
    }

    /**
     * The signature of [data], as WebAuthn wants it. ML-DSA is hedged with fresh random bytes;
     * [randomness] is for tests alone, which give 32 zero bytes to get a vector's signature.
     */
    fun sign(data: ByteArray, randomness: ByteArray? = null): ByteArray {
        check(!wiped) { "The passkey's key was wiped" }
        return if (algorithm == PasskeyAlgorithm.ES256) {
            P256.sign(p256!!, data)
        } else {
            MlDsa.sign(level(), key(), data, randomness = randomness)
        }
    }

    /** Overwrites the seed; the platform's ES256 key can't be. It can't be used after this. */
    fun wipe() {
        seed?.fill(0)
        wiped = true
    }

    companion object {
        /** The ES256 key of [pair]. */
        fun fromP256(pair: KeyPair): PasskeyKey = PasskeyKey(PasskeyAlgorithm.ES256, null, pair.private, P256.point(pair.public))

        /** The ML-DSA key of [seed], 32 bytes, which is copied. */
        fun fromSeed(algorithm: PasskeyAlgorithm, seed: ByteArray): PasskeyKey {
            require(algorithm != PasskeyAlgorithm.ES256) { "ES256 has no seed" }
            require(seed.size == SEED_BYTES) { "An ML-DSA seed is $SEED_BYTES bytes" }
            return PasskeyKey(algorithm, seed.copyOf(), null, null)
        }

        /**
         * The key a passkey record holds: [pkcs8] as the vault keeps it, for the COSE algorithm
         * [cose] the record names. Throws an [IllegalArgumentException] when the two disagree, or
         * the file isn't such a key. An ML-DSA file must be the 54 bytes [toPkcs8] writes, to the
         * byte.
         */
        fun read(pkcs8: ByteArray, cose: Int): PasskeyKey {
            val algorithm = requireNotNull(PasskeyAlgorithm.of(cose)) { "No passkey algorithm $cose" }
            if (algorithm == PasskeyAlgorithm.ES256) {
                val key = try {
                    P256.privateKey(pkcs8)
                } catch (e: GeneralSecurityException) {
                    throw IllegalArgumentException("Not the passkey's P-256 key", e)
                }
                return PasskeyKey(algorithm, null, key, null)
            }
            val prefix = seedPrefix(algorithm)
            require(pkcs8.size == prefix.size + SEED_BYTES && pkcs8.copyOfRange(0, prefix.size).contentEquals(prefix)) {
                "Not the passkey's ML-DSA key"
            }
            return PasskeyKey(algorithm, pkcs8.copyOfRange(prefix.size, pkcs8.size), null, null)
        }
    }
}

/** A new key of [algorithm], from the platform's secure random source. */
fun newPasskeyKey(algorithm: PasskeyAlgorithm): PasskeyKey {
    if (algorithm == PasskeyAlgorithm.ES256) return PasskeyKey.fromP256(P256.newKeyPair())
    val seed = ByteArray(SEED_BYTES).also { SecureRandom().nextBytes(it) }
    try {
        return PasskeyKey.fromSeed(algorithm, seed)
    } finally {
        seed.fill(0)
    }
}

/** DER's AlgorithmIdentifier of an ML-DSA level: the object identifier 2.16.840.1.101.3.4.3.17 to .19, without parameters. */
private fun algorithmIdentifier(algorithm: PasskeyAlgorithm): ByteArray {
    val last = when (algorithm) {
        PasskeyAlgorithm.ML_DSA_44 -> 0x11
        PasskeyAlgorithm.ML_DSA_65 -> 0x12
        PasskeyAlgorithm.ML_DSA_87 -> 0x13
        PasskeyAlgorithm.ES256 -> error("ES256 is no ML-DSA")
    }
    return hex("300b06096086480165030403") + last.toByte()
}

/** An ML-DSA PKCS#8 file of the seed alone (RFC 9881), up to the seed: version 0, the algorithm, then `seed [0]`. */
private fun seedPrefix(algorithm: PasskeyAlgorithm): ByteArray = hex("3034020100") + algorithmIdentifier(algorithm) + hex("04228020")

private fun der(tag: Int, content: ByteArray): ByteArray {
    val n = content.size
    val length = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    return byteArrayOf(tag.toByte()) + length + content
}

private fun hex(text: String): ByteArray = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
