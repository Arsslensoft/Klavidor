package com.arsslensoft.klavidor.devicekeys

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import com.arsslensoft.klavidor.R
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/** Why a device key couldn't be made or used, as `lib/platform/device_keys.dart` reads the error codes. */
sealed class DeviceKeyError(val code: String, message: String?) : Exception(message) {
    /** The phone has no hardware key to hold it. */
    class Unavailable(message: String? = null) : DeviceKeyError("unavailable", message)

    /** There is no key under the tag. */
    class Missing(message: String? = null) : DeviceKeyError("missing", message)

    /** The Keystore failed. */
    class Failed(message: String?) : DeviceKeyError("failed", message)

    /** The person didn't confirm it's them, or there was no screen to ask on. */
    class Cancelled(message: String? = null) : DeviceKeyError("cancelled", message)
}

/**
 * The parts of the device keys that need no Android, so a unit test runs them: names, the parameters the keys are made
 * with, the public point's bytes, and the AES-GCM wrap of the trusted-device key (`lib/crypto/account/trusted_device.dart`).
 */
object DeviceKeyFormat {
    const val PREFIX = "kemlock_device_"

    // The parameters of the keys: P-256 signing and AES-256-GCM wrapping, neither asking the user for anything.
    // The wrapping key of a trusted phone is another kind: see [PRESENCE_PREFIX]
    const val CURVE = "secp256r1"
    const val SIGNATURE = "SHA256withECDSA"
    const val WRAP_KEY_BITS = 256
    const val GCM = "AES/GCM/NoPadding"
    const val IV_LENGTH = 12
    const val TAG_BITS = 128

    /** A sync needs no prompt: the keys need no user authentication, no biometric and no screen lock. */
    const val USER_AUTHENTICATION_REQUIRED = false

    /** StrongBox came with Android 9 (API 28); a key asks for it from there and falls back to the TEE when it is absent. */
    const val STRONGBOX_FIRST_SDK = 28

    fun asksForStrongBox(sdk: Int): Boolean = sdk >= STRONGBOX_FIRST_SDK

    /**
     * The wrapping keys of a trusted phone (`km_trust.dart`): an RSA key pair, so wrapping takes the public half and
     * asks nothing, and unwrapping takes the private half, which the person's biometrics or screen lock opens.
     */
    const val PRESENCE_PREFIX = "trust2."

    /**
     * The wrapping keys of a trusted phone whose wrap also needs a secret kept on the phone. This app makes none on
     * Android yet: they are refused ([isRefused]), and ask for the person wherever one is named.
     */
    const val TRUST3_PREFIX = "trust3."

    /** The wrapping keys of a phone trusted by an earlier version, which ask for nothing. */
    const val OLDEST_TRUST_PREFIX = "trust."

    /**
     * The wrapping keys of an Agent Access approver (`agent_approver_service.dart`): an RSA key pair gated strictly
     * by Class 3 strong biometrics (`AUTH_BIOMETRIC_STRONG`, per-use `CryptoObject`, invalidated on biometric
     * enrollment changes, with no passcode fallback and no weak biometrics).
     */
    const val AGENT_BIO_PREFIX = "agentbio."

    fun asksForPresence(tag: String): Boolean = tag.startsWith(PRESENCE_PREFIX) || tag.startsWith(TRUST3_PREFIX)

    /**
     * Whether no key may be made or used under [tag]: a `trust` tag that is neither of the two this app makes on
     * Android, which would otherwise be made or used without a prompt.
     */
    fun isRefused(tag: String): Boolean =
        tag.startsWith("trust") && !tag.startsWith(OLDEST_TRUST_PREFIX) && !tag.startsWith(PRESENCE_PREFIX)

    fun asksForStrongBiometric(tag: String): Boolean = tag.startsWith(AGENT_BIO_PREFIX)

    fun asksForAuth(tag: String): Boolean = asksForPresence(tag) || asksForStrongBiometric(tag)

    const val RSA_BITS = 2048
    const val OAEP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

    /** Before Android 11 a key opens for this long after the person confirmed it's them. */
    const val PRESENCE_SECONDS = 10

    /** Android's Keystore takes SHA-1 alone for the mask function, so both sides use it. */
    fun oaep() = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    /** [plain] to [publicKey], which only its private half opens. */
    fun wrapFor(publicKey: PublicKey, plain: ByteArray): ByteArray =
        Cipher.getInstance(OAEP).run {
            init(Cipher.ENCRYPT_MODE, publicKey, oaep())
            doFinal(plain)
        }

    /** [plain] under [secret]: the 12-byte IV the cipher made, then the ciphertext and tag. */
    fun seal(secret: SecretKey, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(GCM).apply { init(Cipher.ENCRYPT_MODE, secret) }
        return cipher.iv + cipher.doFinal(plain)
    }

    /** What [seal] returned, opened. A change to it, or another key, throws. */
    fun open(secret: SecretKey, wrapped: ByteArray): ByteArray {
        if (wrapped.size <= IV_LENGTH) throw DeviceKeyError.Failed("The wrapped key is too short")
        val cipher = Cipher.getInstance(GCM).apply {
            init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, wrapped.copyOfRange(0, IV_LENGTH)))
        }
        return cipher.doFinal(wrapped, IV_LENGTH, wrapped.size - IV_LENGTH)
    }

    private val TAG = Regex("^[A-Za-z0-9_.:-]{1,128}$")

    fun isValidTag(tag: String): Boolean = TAG.matches(tag)

    /**
     * What goes back to Dart for [value]. Work that gives nothing back is Kotlin's `Unit`, which the channel's codec
     * can't send: it throws on the main thread and takes the app down.
     */
    fun reply(value: Any?): Any? = if (value is Unit) null else value

    /** The second device key (ML-DSA-87): Android's Keystore makes one from Android 17 (API 37). */
    const val SECOND_FIRST_SDK = 37
    const val SECOND_KEY_ALGORITHM = "ML-DSA-87"
    const val SECOND_SIGNATURE = "ML-DSA"
    const val SECOND_PUBLIC_KEY_LENGTH = 2592
    const val SECOND_SIGNATURE_LENGTH = 4627

    // The start of an ML-DSA-87 SubjectPublicKeyInfo, up to the key itself: the algorithm 2.16.840.1.101.3.4.3.19 and
    // the bit string's head
    private val SECOND_SPKI = intArrayOf(
        0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00,
    ).map { it.toByte() }.toByteArray()

    fun asksForSecondKey(sdk: Int): Boolean = sdk >= SECOND_FIRST_SDK

    /** The raw ML-DSA-87 public key of an X.509 encoding, or null when [encoded] is anything else. */
    fun secondPublicKey(encoded: ByteArray): ByteArray? {
        if (encoded.size != SECOND_SPKI.size + SECOND_PUBLIC_KEY_LENGTH) return null
        if (!encoded.copyOfRange(0, SECOND_SPKI.size).contentEquals(SECOND_SPKI)) return null
        return encoded.copyOfRange(SECOND_SPKI.size, encoded.size)
    }

    /** The Keystore alias of the key under [tag]. */
    fun alias(tag: String): String = PREFIX + tag

    /** A P-256 public point as X9.63 uncompressed: 0x04, x, y, each coordinate 32 bytes. */
    fun uncompressedPoint(x: BigInteger, y: BigInteger): ByteArray = byteArrayOf(4) + fixed(x) + fixed(y)

    private fun fixed(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        // BigInteger adds a sign byte to a value whose top bit is set
        val unsigned = if (bytes.size > 32 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
        require(unsigned.size <= 32) { "a P-256 coordinate is at most 32 bytes" }
        return ByteArray(32 - unsigned.size) + unsigned
    }
}

/**
 * The Keystore keys behind the Klavidor Server session, alias `kemlock_device_<tag>`: an EC P-256 key that signs
 * DPoP proofs (SHA-256 with ECDSA), and the key that wraps the trusted-device key. Both are in StrongBox where the
 * phone has one, then in the TEE. A signing key needs no user authentication, so a sync needs no prompt; a trusted
 * phone's wrapping key opens nothing without the person ([DeviceKeyFormat.PRESENCE_PREFIX]).
 * A Keystore that keeps its keys in software (an emulator) is no hardware key: the key is deleted and the phone
 * answers `unavailable`, and Dart uses its own software key.
 */
object DeviceKeystore {
    private const val STORE = "AndroidKeyStore"

    private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

    /** Whether the phone's Keystore can hold keys in hardware at all; whether it does is known once one is made. */
    fun hardware(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M

    /** Makes the signing key under [tag], replacing any earlier one, and returns its public point. */
    fun createSigning(tag: String): ByteArray {
        delete(tag)
        val alias = DeviceKeyFormat.alias(tag)
        try {
            val pair = try {
                generateSigning(alias, strongBox = DeviceKeyFormat.asksForStrongBox(Build.VERSION.SDK_INT))
            } catch (e: Exception) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) generateSigning(alias, strongBox = false) else throw e
            }
            val info = KeyFactory.getInstance(pair.private.algorithm, STORE).getKeySpec(pair.private, KeyInfo::class.java)
            if (!inHardware(info)) throw DeviceKeyError.Unavailable("The Keystore keeps its keys in software")
            val point = (pair.public as ECPublicKey).w
            return DeviceKeyFormat.uncompressedPoint(point.affineX, point.affineY)
        } catch (e: Exception) {
            runCatching { delete(tag) }
            throw e
        }
    }

    private fun generateSigning(alias: String, strongBox: Boolean): java.security.KeyPair {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(DeviceKeyFormat.CURVE))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(DeviceKeyFormat.USER_AUTHENTICATION_REQUIRED)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).run {
            initialize(spec.build())
            generateKeyPair()
        }
    }

    /**
     * Makes the wrapping key of a trusted phone under [tag]. A phone with no screen lock can't ask for the person, and
     * has no such key.
     */
    fun createPresence(context: Context, tag: String) {
        delete(tag)
        if (!context.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            throw DeviceKeyError.Unavailable("The phone has no screen lock")
        }
        val alias = DeviceKeyFormat.alias(tag)
        try {
            val pair = try {
                generatePresence(alias, strongBox = DeviceKeyFormat.asksForStrongBox(Build.VERSION.SDK_INT))
            } catch (e: Exception) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) generatePresence(alias, strongBox = false) else throw e
            }
            val info = KeyFactory.getInstance(pair.private.algorithm, STORE).getKeySpec(pair.private, KeyInfo::class.java)
            if (!inHardware(info)) throw DeviceKeyError.Unavailable("The Keystore keeps its keys in software")
            // The person must be asked by the hardware itself, not only by the system around it
            if (!info.isUserAuthenticationRequirementEnforcedBySecureHardware) {
                throw DeviceKeyError.Unavailable("The Keystore doesn't ask for the person in hardware")
            }
        } catch (e: Exception) {
            runCatching { delete(tag) }
            throw e
        }
    }

    private fun generatePresence(alias: String, strongBox: Boolean): java.security.KeyPair {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(DeviceKeyFormat.RSA_BITS)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            // A new fingerprint must not cost an account with no password its way back in
            .setInvalidatedByBiometricEnrollment(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // 0 seconds: each use needs the prompt made for it
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
            @Suppress("DEPRECATION")
            spec.setUserAuthenticationValidityDurationSeconds(DeviceKeyFormat.PRESENCE_SECONDS)
        }
        // Older releases lose track of an unlock by face or a trusted device, and refuse an unlocked phone
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) spec.setUnlockedDeviceRequired(true)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, STORE).run {
            initialize(spec.build())
            generateKeyPair()
        }
    }

    /**
     * Makes a strong-biometric-only wrapping key under [tag] (`agentbio.`): requires Class 3 strong biometrics
     * (`BIOMETRIC_STRONG`), per-use `CryptoObject` authorization (`0` / `-1` timeout), and invalidation on any new
     * biometric enrollment — never passcode fallback or weak biometrics.
     */
    fun createStrongBiometric(context: Context, tag: String) {
        delete(tag)
        if (BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            throw DeviceKeyError.Unavailable("The phone has no strong biometrics enrolled")
        }
        val alias = DeviceKeyFormat.alias(tag)
        try {
            val pair = try {
                generateStrongBiometric(alias, strongBox = DeviceKeyFormat.asksForStrongBox(Build.VERSION.SDK_INT))
            } catch (e: Exception) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) {
                    generateStrongBiometric(alias, strongBox = false)
                } else {
                    throw e
                }
            }
            val info = KeyFactory.getInstance(pair.private.algorithm, STORE).getKeySpec(pair.private, KeyInfo::class.java)
            if (!inHardware(info)) throw DeviceKeyError.Unavailable("The Keystore keeps its keys in software")
            if (!info.isUserAuthenticationRequirementEnforcedBySecureHardware) {
                throw DeviceKeyError.Unavailable("The Keystore doesn't enforce strong biometrics in hardware")
            }
        } catch (e: Exception) {
            runCatching { delete(tag) }
            throw e
        }
    }

    private fun generateStrongBiometric(alias: String, strongBox: Boolean): java.security.KeyPair {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(DeviceKeyFormat.RSA_BITS)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // 0 seconds + AUTH_BIOMETRIC_STRONG only: per-use CryptoObject, no passcode fallback
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            // -1 seconds: per-use CryptoObject bound to strong biometrics only, no validity window
            @Suppress("DEPRECATION")
            spec.setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) spec.setUnlockedDeviceRequired(true)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, STORE).run {
            initialize(spec.build())
            generateKeyPair()
        }
    }

    /** A cipher that unwraps with [tag]'s private key, once the person confirmed. */
    fun decrypter(tag: String): Cipher {
        val key = keyStore().getKey(DeviceKeyFormat.alias(tag), null) as? PrivateKey ?: throw DeviceKeyError.Missing()
        return Cipher.getInstance(DeviceKeyFormat.OAEP).apply { init(Cipher.DECRYPT_MODE, key, DeviceKeyFormat.oaep()) }
    }

    /** Makes the wrapping key under [tag], replacing any earlier one. */
    fun createWrapping(tag: String) {
        delete(tag)
        val alias = DeviceKeyFormat.alias(tag)
        try {
            val key = try {
                generateWrapping(alias, strongBox = DeviceKeyFormat.asksForStrongBox(Build.VERSION.SDK_INT))
            } catch (e: Exception) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) generateWrapping(alias, strongBox = false) else throw e
            }
            val info = SecretKeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (!inHardware(info)) throw DeviceKeyError.Unavailable("The Keystore keeps its keys in software")
        } catch (e: Exception) {
            runCatching { delete(tag) }
            throw e
        }
    }

    private fun generateWrapping(alias: String, strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(DeviceKeyFormat.WRAP_KEY_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(DeviceKeyFormat.USER_AUTHENTICATION_REQUIRED)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
            init(spec.build())
            generateKey()
        }
    }

    @Suppress("DEPRECATION")
    private fun inHardware(info: KeyInfo): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) info.securityLevel != KeyProperties.SECURITY_LEVEL_SOFTWARE else info.isInsideSecureHardware

    /** The signing key's public point, or null when there is no key under [tag]. */
    fun point(tag: String): ByteArray? {
        val certificate = keyStore().getCertificate(DeviceKeyFormat.alias(tag)) ?: return null
        // A trusted phone's wrapping key is a pair too, with no point to give
        val point = (certificate.publicKey as? ECPublicKey)?.w ?: return null
        return DeviceKeyFormat.uncompressedPoint(point.affineX, point.affineY)
    }

    /** Whether a key, of either use, is under [tag]. */
    fun exists(tag: String): Boolean = keyStore().containsAlias(DeviceKeyFormat.alias(tag))

    /**
     * Whether the key under [tag] can still be used. A trusted phone's key dies with the screen lock, while its name can
     * stay in the Keystore. Preparing a cipher asks the person nothing.
     */
    fun usable(context: Context, tag: String): Boolean {
        if (!exists(tag)) return false
        if (!DeviceKeyFormat.asksForAuth(tag)) return true
        if (DeviceKeyFormat.asksForStrongBiometric(tag)) {
            if (BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) return false
        } else if (!context.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            return false
        }
        return try {
            decrypter(tag)
            true
        } catch (_: KeyPermanentlyInvalidatedException) {
            false
        } catch (_: UnrecoverableKeyException) {
            false
        } catch (_: DeviceKeyError.Missing) {
            false
        } catch (_: UserNotAuthenticatedException) {
            // Before Android 11 a presence key opens only just after the person confirmed
            !DeviceKeyFormat.asksForStrongBiometric(tag)
        }
    }

    /** An ECDSA signature of [message], SHA-256, DER encoded. */
    fun sign(tag: String, message: ByteArray): ByteArray {
        val key = keyStore().getKey(DeviceKeyFormat.alias(tag), null) as? PrivateKey ?: throw DeviceKeyError.Missing()
        return Signature.getInstance(DeviceKeyFormat.SIGNATURE).run {
            initSign(key)
            update(message)
            sign()
        }
    }

    /**
     * [key] under the wrapping key: to the public half of a trusted phone's pair, and otherwise the 12-byte IV the
     * Keystore made, then the ciphertext and tag.
     */
    fun wrap(tag: String, key: ByteArray): ByteArray {
        if (!DeviceKeyFormat.asksForAuth(tag)) return DeviceKeyFormat.seal(secretKey(tag), key)
        val certificate = keyStore().getCertificate(DeviceKeyFormat.alias(tag)) ?: throw DeviceKeyError.Missing()
        // A copy of the public key outside the Keystore, which would ask for the person here too
        val public = KeyFactory.getInstance(certificate.publicKey.algorithm).generatePublic(X509EncodedKeySpec(certificate.publicKey.encoded))
        return DeviceKeyFormat.wrapFor(public, key)
    }

    /** What [wrap] returned, opened. A change to it, or another key, fails. */
    fun unwrap(tag: String, wrapped: ByteArray): ByteArray = DeviceKeyFormat.open(secretKey(tag), wrapped)

    private fun secretKey(tag: String): SecretKey =
        keyStore().getKey(DeviceKeyFormat.alias(tag), null) as? SecretKey ?: throw DeviceKeyError.Missing()

    /**
     * Makes the second device key under [tag], replacing any earlier one, and returns its public key. A phone whose
     * Keystore can't make an ML-DSA-87 key in secure hardware and sign with it answers `unavailable`, keeps nothing,
     * and Dart uses a key of its own.
     */
    fun createSecond(tag: String): ByteArray {
        if (!DeviceKeyFormat.asksForSecondKey(Build.VERSION.SDK_INT)) throw DeviceKeyError.Unavailable("Android 17 makes the first such keys")
        delete(tag)
        val alias = DeviceKeyFormat.alias(tag)
        try {
            val pair = try {
                generateSecond(alias, strongBox = true)
            } catch (_: Exception) {
                generateSecond(alias, strongBox = false)
            }
            val info = KeyFactory.getInstance(pair.private.algorithm, STORE).getKeySpec(pair.private, KeyInfo::class.java)
            if (!inSecureHardware(info)) throw DeviceKeyError.Unavailable("The Keystore keeps its keys in software")
            val public = secondPoint(tag) ?: throw DeviceKeyError.Unavailable("The public key can't be read")
            // A key that can't sign is found out now, not at the first refresh
            if (secondSign(tag, byteArrayOf(0)).size != DeviceKeyFormat.SECOND_SIGNATURE_LENGTH) {
                throw DeviceKeyError.Unavailable("The key doesn't sign as expected")
            }
            return public
        } catch (e: Exception) {
            runCatching { delete(tag) }
            throw e as? DeviceKeyError.Unavailable ?: DeviceKeyError.Unavailable(e.message)
        }
    }

    private fun generateSecond(alias: String, strongBox: Boolean): java.security.KeyPair {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setUserAuthenticationRequired(DeviceKeyFormat.USER_AUTHENTICATION_REQUIRED)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        return KeyPairGenerator.getInstance(DeviceKeyFormat.SECOND_KEY_ALGORITHM, STORE).run {
            initialize(spec.build())
            generateKeyPair()
        }
    }

    /** Only a level that says secure hardware counts: an unknown or software one does not. */
    private fun inSecureHardware(info: KeyInfo): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && info.securityLevel in setOf(
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
            KeyProperties.SECURITY_LEVEL_STRONGBOX,
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
        )

    /** The second key's public key, or null when there is none under [tag]. Throws when the Keystore can't say. */
    fun secondPoint(tag: String): ByteArray? {
        val alias = DeviceKeyFormat.alias(tag)
        val store = keyStore()
        val certificate = store.getCertificate(alias)
        if (certificate == null) {
            // getCertificate answers null for a passing error too: getKey says which. Null is no key, a throw is a failure
            if (store.getKey(alias, null) == null) return null
            throw DeviceKeyError.Failed("The key's certificate can't be read")
        }
        return DeviceKeyFormat.secondPublicKey(certificate.publicKey.encoded)
    }

    /** A pure ML-DSA-87 signature of [message], with an empty context. */
    fun secondSign(tag: String, message: ByteArray): ByteArray {
        val key = keyStore().getKey(DeviceKeyFormat.alias(tag), null) as? PrivateKey ?: throw DeviceKeyError.Missing()
        return try {
            Signature.getInstance(DeviceKeyFormat.SECOND_SIGNATURE).run {
                initSign(key)
                update(message)
                sign()
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DeviceKeyError.Missing(e.message)
        }
    }

    fun delete(tag: String) {
        val store = keyStore()
        val alias = DeviceKeyFormat.alias(tag)
        if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    /** Deletes every device key, and no other key of the app (unlock and autofill keys stay). */
    fun deleteAll() {
        val store = keyStore()
        store.aliases().toList().filter { it.startsWith(DeviceKeyFormat.PREFIX) }.forEach(store::deleteEntry)
    }
}

/**
 * The app's side of `com.klavidor.app/device_keys` (lib/platform/device_keys.dart). Making a StrongBox key can take
 * seconds, so Keystore work runs off the main thread.
 */
class DeviceKeyChannel(messenger: BinaryMessenger, private val context: Context) : MethodChannel.MethodCallHandler {
    private val channel = MethodChannel(messenger, "com.klavidor.app/device_keys")
    private val main = Handler(Looper.getMainLooper())

    /** The screen the person is asked on, while one is attached to the engine. */
    var activity: FragmentActivity? = null

    init {
        channel.setMethodCallHandler(this)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        if (call.method == "hardware") return result.success(DeviceKeystore.hardware())
        if (call.method == "deleteAll") return background(result) { DeviceKeystore.deleteAll() }
        val tag = call.argument<String>("tag")
        if (tag == null || !DeviceKeyFormat.isValidTag(tag)) return result.error("failed", "No valid tag", null)
        // Asking about such a key, or deleting it, finds none
        if (DeviceKeyFormat.isRefused(tag) && call.method in setOf("create", "sign", "wrap", "unwrap")) {
            return result.error("unavailable", "This phone can't make that key", null)
        }
        when (call.method) {
            "create" -> {
                val use = call.argument<String>("use")
                background(result) {
                    when (use) {
                        "signing" -> mapOf("protection" to "keystore", "point" to DeviceKeystore.createSigning(tag))
                        "wrapping" -> {
                            when {
                                DeviceKeyFormat.asksForStrongBiometric(tag) -> DeviceKeystore.createStrongBiometric(context, tag)
                                DeviceKeyFormat.asksForPresence(tag) -> DeviceKeystore.createPresence(context, tag)
                                else -> DeviceKeystore.createWrapping(tag)
                            }
                            mapOf("protection" to "keystore")
                        }
                        else -> throw DeviceKeyError.Failed("Unknown use")
                    }
                }
            }
            "info" -> background(result) {
                if (!DeviceKeystore.exists(tag)) null else mapOf("protection" to "keystore", "point" to DeviceKeystore.point(tag))
            }
            "usable" -> background(result) { DeviceKeystore.usable(context, tag) }
            "sign" -> {
                val message = call.argument<ByteArray>("message") ?: return result.error("failed", "No message", null)
                background(result) { DeviceKeystore.sign(tag, message) }
            }
            "wrap" -> {
                val data = call.argument<ByteArray>("data") ?: return result.error("failed", "No data", null)
                background(result) { DeviceKeystore.wrap(tag, data) }
            }
            "unwrap" -> {
                val data = call.argument<ByteArray>("data") ?: return result.error("failed", "No data", null)
                when {
                    DeviceKeyFormat.asksForStrongBiometric(tag) ->
                        unwrapForStrongBiometric(tag, data, call.argument<String>("reason").orEmpty(), result)
                    DeviceKeyFormat.asksForPresence(tag) ->
                        unwrapForPerson(tag, data, call.argument<String>("reason").orEmpty(), result)
                    else -> background(result) { DeviceKeystore.unwrap(tag, data) }
                }
            }
            "createSecond" -> background(result) {
                mapOf("protection" to "keystore", "publicKey" to DeviceKeystore.createSecond(tag))
            }
            "secondInfo" -> background(result) { DeviceKeystore.secondPoint(tag) }
            "secondSign" -> {
                val message = call.argument<ByteArray>("message") ?: return result.error("failed", "No message", null)
                background(result) { DeviceKeystore.secondSign(tag, message) }
            }
            "delete" -> background(result) { DeviceKeystore.delete(tag) }
            else -> result.notImplemented()
        }
    }

    /**
     * Unwraps an `agentbio.` key strictly via a per-use Class 3 `BIOMETRIC_STRONG` `CryptoObject` prompt
     * with no device-credential fallback and no weak biometrics. Invalidated keys fail closed as `missing`
     * so Agent Access requires re-enrollment.
     */
    private fun unwrapForStrongBiometric(tag: String, wrapped: ByteArray, reason: String, answer: MethodChannel.Result) {
        val screen = activity
        if (screen == null || screen.isFinishing || screen.isDestroyed || screen.supportFragmentManager.isStateSaved) {
            return answer.error("cancelled", "No screen to ask on", null)
        }
        val result = Once(answer)
        val gone = object : DefaultLifecycleObserver {
            override fun onDestroy(owner: LifecycleOwner) = result.error("cancelled", "The screen closed", null)
        }
        screen.lifecycle.addObserver(gone)
        result.done = { screen.lifecycle.removeObserver(gone) }
        val cipher = try {
            DeviceKeystore.decrypter(tag)
        } catch (_: KeyPermanentlyInvalidatedException) {
            runCatching { DeviceKeystore.delete(tag) }
            return result.error("missing", "Biometrics changed; re-enroll this phone", null)
        } catch (_: UnrecoverableKeyException) {
            runCatching { DeviceKeystore.delete(tag) }
            return result.error("missing", "Biometric key invalidated; re-enroll this phone", null)
        } catch (e: DeviceKeyError) {
            return result.error(e.code, e.message, null)
        } catch (e: Exception) {
            return result.error("failed", e.message, null)
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(reason.ifEmpty { "Klavidor" })
            .setNegativeButtonText(screen.getString(R.string.unlock_cancel))
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setConfirmationRequired(false)
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(authenticated: BiometricPrompt.AuthenticationResult) {
                val authorised = authenticated.cryptoObject?.cipher
                    ?: return result.error("failed", "The prompt gave back no key", null)
                background(result) { authorised.doFinal(wrapped) }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                result.error("cancelled", errString.toString(), null)
            }
        }
        try {
            BiometricPrompt(screen, ContextCompat.getMainExecutor(screen), callback)
                .authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (e: Exception) {
            result.error("failed", e.message, null)
        }
    }

    /**
     * Unwraps with a trusted phone's key once the person confirmed with their biometrics or screen lock. From
     * Android 11 the prompt authorises that one use; before, the key opens for a few seconds after it.
     */
    private fun unwrapForPerson(tag: String, wrapped: ByteArray, reason: String, answer: MethodChannel.Result) {
        val screen = activity
        if (screen == null || screen.isFinishing || screen.isDestroyed || screen.supportFragmentManager.isStateSaved) {
            return answer.error("cancelled", "No screen to ask on", null)
        }
        val result = Once(answer)
        // A screen that goes takes its prompt along without a word, and the app would wait for good
        val gone = object : DefaultLifecycleObserver {
            override fun onDestroy(owner: LifecycleOwner) = result.error("cancelled", "The screen closed", null)
        }
        screen.lifecycle.addObserver(gone)
        result.done = { screen.lifecycle.removeObserver(gone) }
        val perUse = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
        val cipher = try {
            if (perUse) DeviceKeystore.decrypter(tag) else null
        } catch (e: DeviceKeyError) {
            return result.error(e.code, e.message, null)
        } catch (e: Exception) {
            return result.error("failed", e.message, null)
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(reason.ifEmpty { "Klavidor" })
            .setAllowedAuthenticators(if (perUse) BIOMETRIC_STRONG or DEVICE_CREDENTIAL else BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
            .setConfirmationRequired(false)
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(authenticated: BiometricPrompt.AuthenticationResult) {
                val authorised = authenticated.cryptoObject?.cipher
                background(result) {
                    try {
                        (authorised ?: DeviceKeystore.decrypter(tag)).doFinal(wrapped)
                    } catch (e: UserNotAuthenticatedException) {
                        // Before Android 11 a weak face unlock passes the prompt and opens no key
                        throw DeviceKeyError.Cancelled(e.message)
                    }
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                result.error("cancelled", errString.toString(), null)
            }
        }
        try {
            val prompt = BiometricPrompt(screen, ContextCompat.getMainExecutor(screen), callback)
            if (cipher != null) prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher)) else prompt.authenticate(info)
        } catch (e: Exception) {
            result.error("failed", e.message, null)
        }
    }

    private fun background(result: MethodChannel.Result, work: () -> Any?) {
        worker.execute {
            try {
                val answer = work()
                main.post { result.success(DeviceKeyFormat.reply(answer)) }
            } catch (e: DeviceKeyError) {
                main.post { result.error(e.code, e.message, null) }
            } catch (e: Exception) {
                main.post { result.error("failed", e.message, null) }
            }
        }
    }

    /** Answers [result] the first time only; everything here answers on the main thread. */
    private class Once(private val result: MethodChannel.Result) : MethodChannel.Result {
        var done: () -> Unit = {}
        private var answered = false

        private fun once(answer: () -> Unit) {
            if (answered) return
            answered = true
            done()
            answer()
        }

        override fun success(value: Any?) = once { result.success(value) }

        override fun error(code: String, message: String?, details: Any?) = once { result.error(code, message, details) }

        override fun notImplemented() = once { result.notImplemented() }
    }

    private companion object {
        val worker = Executors.newSingleThreadExecutor()
    }
}
