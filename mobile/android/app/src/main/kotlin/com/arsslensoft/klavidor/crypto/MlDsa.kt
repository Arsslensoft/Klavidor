package com.arsslensoft.klavidor.crypto

import java.security.SecureRandom

/**
 * ML-DSA (FIPS 204, pure) on mldsa-native, libklavidor_mldsa (mobile/native/mldsa). A signing key is its 32-byte seed,
 * which stays the caller's to wipe; the native side wipes the copies it makes. A wrong length is an
 * [IllegalArgumentException].
 */
object MlDsa {
    enum class Level(val id: Int, val publicKeyBytes: Int, val secretKeyBytes: Int, val signatureBytes: Int) {
        L44(44, 1312, 2560, 2420),
        L65(65, 1952, 4032, 3309),
        L87(87, 2592, 4896, 4627),
    }

    private const val SEED_BYTES = 32
    private const val RANDOMNESS_BYTES = 32
    private const val CONTEXT_MAX_BYTES = 255

    // KMLDSA_OK and KMLDSA_INVALID_SIGNATURE of kmldsa.h
    private const val OK = 0
    private const val INVALID_SIGNATURE = 1

    /**
     * Whether libklavidor_mldsa loaded. Where it did not, every function that reaches it throws an
     * [UnsatisfiedLinkError], so a caller that can do without ML-DSA asks this first.
     */
    val isAvailable: Boolean = try {
        System.loadLibrary("klavidor_mldsa")
        true
    } catch (e: UnsatisfiedLinkError) {
        false
    }

    fun publicKeyFromSeed(level: Level, seed: ByteArray): ByteArray {
        require(seed.size == SEED_BYTES) { "an ML-DSA seed is $SEED_BYTES bytes" }
        val publicKey = ByteArray(level.publicKeyBytes)
        check(nativePublicKey(level.id, seed, publicKey) == OK) { "ML-DSA key generation failed" }
        return publicKey
    }

    /**
     * Signs [message] in [context]: hedged with fresh random bytes when [randomness] is null, else with the 32 bytes
     * given, all zeros for FIPS 204's deterministic variant.
     */
    fun sign(
        level: Level,
        seed: ByteArray,
        message: ByteArray,
        context: ByteArray = ByteArray(0),
        randomness: ByteArray? = null,
    ): ByteArray {
        require(seed.size == SEED_BYTES) { "an ML-DSA seed is $SEED_BYTES bytes" }
        return signWith(level, context, randomness) { rnd, out -> nativeSign(level.id, seed, message, context, rnd, out) }
    }

    /** As [sign] with an expanded secret key, which is what NIST's signing vectors give. */
    internal fun signWithSecretKey(
        level: Level,
        secretKey: ByteArray,
        message: ByteArray,
        context: ByteArray = ByteArray(0),
        randomness: ByteArray? = null,
    ): ByteArray {
        require(secretKey.size == level.secretKeyBytes) { "an ML-DSA-${level.id} secret key is ${level.secretKeyBytes} bytes" }
        return signWith(level, context, randomness) { rnd, out ->
            nativeSignWithSecretKey(level.id, secretKey, message, context, rnd, out)
        }
    }

    /** False for a signature that does not verify. */
    fun verify(
        level: Level,
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean {
        require(publicKey.size == level.publicKeyBytes) { "an ML-DSA-${level.id} public key is ${level.publicKeyBytes} bytes" }
        require(signature.size == level.signatureBytes) { "an ML-DSA-${level.id} signature is ${level.signatureBytes} bytes" }
        require(context.size <= CONTEXT_MAX_BYTES) { "a context is at most $CONTEXT_MAX_BYTES bytes" }
        return when (nativeVerify(level.id, publicKey, message, context, signature)) {
            OK -> true
            INVALID_SIGNATURE -> false
            else -> error("ML-DSA verification failed")
        }
    }

    private fun signWith(
        level: Level,
        context: ByteArray,
        randomness: ByteArray?,
        call: (ByteArray, ByteArray) -> Int,
    ): ByteArray {
        require(context.size <= CONTEXT_MAX_BYTES) { "a context is at most $CONTEXT_MAX_BYTES bytes" }
        require(randomness == null || randomness.size == RANDOMNESS_BYTES) { "the randomness is $RANDOMNESS_BYTES bytes" }
        val rnd = randomness ?: ByteArray(RANDOMNESS_BYTES).also { SecureRandom().nextBytes(it) }
        val out = ByteArray(level.signatureBytes)
        try {
            check(call(rnd, out) == OK) { "ML-DSA signing failed" }
        } finally {
            if (randomness == null) rnd.fill(0)
        }
        return out
    }

    private external fun nativePublicKey(level: Int, seed: ByteArray, publicKey: ByteArray): Int

    private external fun nativeSign(
        level: Int,
        seed: ByteArray,
        message: ByteArray,
        context: ByteArray,
        randomness: ByteArray,
        signature: ByteArray,
    ): Int

    private external fun nativeSignWithSecretKey(
        level: Int,
        secretKey: ByteArray,
        message: ByteArray,
        context: ByteArray,
        randomness: ByteArray,
        signature: ByteArray,
    ): Int

    private external fun nativeVerify(
        level: Int,
        publicKey: ByteArray,
        message: ByteArray,
        context: ByteArray,
        signature: ByteArray,
    ): Int
}
