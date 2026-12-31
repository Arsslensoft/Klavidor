package com.arsslensoft.klavidor.crypto

import com.arsslensoft.klavidor.autofill.fixture
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * NIST's ACVP cases for the three parameter sets, against the real library: a JVM can't load an Android .so, so this
 * needs the build machine's own (mobile/native/mldsa/CMakeLists.txt, with -DKLAVIDOR_MLDSA_JNI=ON).
 */
class MlDsaTest {
    private val message = "a message".toByteArray()

    private fun String.hex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun JSONObject.bytes(field: String): ByteArray = getString(field).hex()

    private fun JSONObject.objects(field: String): List<JSONObject> =
        getJSONArray(field).let { array -> (0 until array.length()).map { array.getJSONObject(it) } }

    private fun acvp(level: MlDsa.Level, suffix: String): JSONObject =
        JSONObject(fixture("keys/acvp/ml-dsa-${level.id}$suffix.json").readText())

    /** The cases of a signing or verification file, each with its group. */
    private fun cases(level: MlDsa.Level, kind: String): List<Pair<JSONObject, JSONObject>> =
        acvp(level, "-$kind").objects("testGroups").flatMap { group -> group.objects("tests").map { group to it } }

    @Test
    fun saysThatTheLibraryLoaded() {
        assertTrue(MlDsa.isAvailable)
    }

    @Test
    fun givesNistsKnownPublicKeys() {
        for (level in MlDsa.Level.entries) {
            val cases = acvp(level, "").objects("keyGen")
            assertEquals(3, cases.size)
            for (v in cases) {
                assertArrayEquals("$level ${v.getInt("tcId")}", v.bytes("pk"), MlDsa.publicKeyFromSeed(level, v.bytes("seed")))
            }
        }
    }

    @Test
    fun givesNistsKnownSignatures() {
        for (level in MlDsa.Level.entries) {
            val cases = cases(level, "sigGen")
            assertEquals(12, cases.size)
            for ((group, v) in cases) {
                // The deterministic variant signs with 32 zero bytes of randomness.
                val randomness = if (group.getBoolean("deterministic")) ByteArray(32) else v.bytes("rnd")
                val signature = MlDsa.signWithSecretKey(level, v.bytes("sk"), v.bytes("message"), v.bytes("context"), randomness)
                assertArrayEquals("$level ${v.getInt("tcId")}", v.bytes("signature"), signature)
            }
        }
    }

    @Test
    fun givesNistsVerdicts() {
        for (level in MlDsa.Level.entries) {
            val cases = cases(level, "sigVer")
            assertTrue(cases.any { it.second.getBoolean("testPassed") })
            assertTrue(cases.any { !it.second.getBoolean("testPassed") })
            for ((_, v) in cases) {
                assertEquals(
                    "$level ${v.getInt("tcId")}: ${v.getString("reason")}",
                    v.getBoolean("testPassed"),
                    MlDsa.verify(level, v.bytes("pk"), v.bytes("message"), v.bytes("signature"), v.bytes("context")),
                )
            }
        }
    }

    @Test
    fun signsFromASeed() {
        for (level in MlDsa.Level.entries) {
            val v = acvp(level, "").objects("keyGen").first()
            val seed = v.bytes("seed")
            val context = "a context".toByteArray()
            assertArrayEquals(
                MlDsa.signWithSecretKey(level, v.bytes("sk"), message, context, ByteArray(32)),
                MlDsa.sign(level, seed, message, context, ByteArray(32)),
            )
            // Hedged when no randomness is given
            val first = MlDsa.sign(level, seed, message)
            val second = MlDsa.sign(level, seed, message)
            assertFalse(first.contentEquals(second))
            assertTrue(MlDsa.verify(level, v.bytes("pk"), message, first))
            assertTrue(MlDsa.verify(level, v.bytes("pk"), message, second))
            assertFalse(MlDsa.verify(level, v.bytes("pk"), message, first, context))
        }
    }

    @Test
    fun refusesWrongLengths() {
        val level = MlDsa.Level.L65
        val seed = ByteArray(32)
        val publicKey = MlDsa.publicKeyFromSeed(level, seed)
        val signature = MlDsa.sign(level, seed, message)
        assertThrows(IllegalArgumentException::class.java) { MlDsa.publicKeyFromSeed(level, ByteArray(31)) }
        assertThrows(IllegalArgumentException::class.java) { MlDsa.sign(level, ByteArray(33), message) }
        assertThrows(IllegalArgumentException::class.java) { MlDsa.sign(level, seed, message, ByteArray(256)) }
        assertThrows(IllegalArgumentException::class.java) { MlDsa.sign(level, seed, message, randomness = ByteArray(31)) }
        assertThrows(IllegalArgumentException::class.java) { MlDsa.verify(level, publicKey.copyOf(1951), message, signature) }
        assertThrows(IllegalArgumentException::class.java) { MlDsa.verify(level, publicKey, message, signature.copyOf(3310)) }
    }
}
