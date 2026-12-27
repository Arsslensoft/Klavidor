package com.arsslensoft.klavidor.autofill

import com.arsslensoft.klavidor.passkeys.B64
import com.arsslensoft.klavidor.passkeys.Inbox
import com.arsslensoft.klavidor.passkeys.InboxRecord
import com.arsslensoft.klavidor.passkeys.Json
import com.arsslensoft.klavidor.passkeys.P256
import com.arsslensoft.klavidor.passkeys.PasskeyStore
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.PrivateKey
import java.security.ProviderException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A seal as version 2 wrote it, from the DEK's public point alone. */
private fun sealedByAnEarlierVersion(publicPoint: ByteArray, plain: ByteArray): String {
    val pair = P256.newKeyPair()
    val epk = P256.point(pair.public)
    val nonce = ByteArray(12) { it.toByte() }
    val key = Inbox.hkdf(P256.sharedSecret(pair.private, publicPoint), salt = epk + publicPoint, info = "kemlock-autofill-v2".toByteArray())
    val ct = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        doFinal(plain)
    }
    return JSONObject().put("v", 2).put("epk", B64.encode(epk)).put("nonce", B64.encode(nonce)).put("ct", B64.encode(ct)).toString()
}

class BoundSealTest {
    private val inbox = JSONObject(fixture("passkeys/passkeys.json").readText()).getJSONObject("inbox")
    private val recipient = B64.decode(inbox.getJSONObject("key").getString("point"))
    private val recipientKey: PrivateKey = P256.privateKey(B64.decode(inbox.getJSONObject("key").getString("privateKey")))
    private val ephemeral = inbox.getJSONObject("ephemeral").let {
        P256.privateKey(B64.decode(it.getString("privateKey"))) to B64.decode(it.getString("point"))
    }
    private val root: File = Files.createTempDirectory("bound").toFile()

    private val pair = P256.newKeyPair()
    private val point = P256.point(pair.public)
    private val scalar = P256.scalar(pair.private)
    private val binder = SoftwareBinder()
    private val dek = AutofillDek(scalar, P256.pkcs8(scalar, point), point, binder)
    private val emptyCopy = """{"v":1,"vault":"main","accounts":[]}"""

    @After
    fun cleanUp() {
        root.deleteRecursively()
    }

    @Test
    fun sealsAndOpensTheFixedCopy() {
        val plain = Bound.case("copy").getString("plaintext").toByteArray()

        val sealed = AutofillEnvelope.sealTo(recipient, plain, SoftwareBinder(), ephemeral, Bound.nonce("copy"))

        assertEquals(Bound.file("copy"), sealed)
        assertArrayEquals(Bound.binderId(), SoftwareBinder().id())
        assertArrayEquals(plain, AutofillEnvelope.openWith(recipientKey, recipient, Bound.file("copy"), SoftwareBinder()))
    }

    @Test
    fun opensNothingWithoutTheBinderKeyItWasSealedWith() {
        val sealed = dek.seal("secret".toByteArray())
        assertEquals("secret", String(dek.open(sealed)))
        assertEquals(3, JSONObject(sealed).getInt("v"))

        // Another phone's key, and none at all: said before anything is tried
        for (other in listOf(SoftwareBinder(ByteArray(32) { 1 }), SoftwareBinder(null))) {
            assertThrows(BinderLostException::class.java) { AutofillEnvelope.openWith(pair.private, point, sealed, other) }
        }
        // The DEK with a binder that only claims to be the one opens nothing either
        val claims = object : SoftwareBinder(ByteArray(32) { 1 }) {
            override fun id(): ByteArray = Bound.binderId()
        }
        assertThrows(AEADBadTagException::class.java) { AutofillEnvelope.openWith(pair.private, point, sealed, claims) }
    }

    @Test
    fun aCopyAndPicksFromBeforeAreOpenedOnceAndWrittenAgain() {
        val copy = File(root, "main.copy")
        copy.writeText(sealedByAnEarlierVersion(point, emptyCopy.toByteArray()))
        copy.setLastModified(1_700_000_000_000)
        val picks = File(root, "main.picks")
        picks.writeText(
            listOf("l1" to "a.test", "l2" to "b.test").joinToString("") { (account, host) ->
                sealedByAnEarlierVersion(point, Pick("main", Target.web(host), account).toJson().toByteArray()) + "\n"
            },
        )
        val store = AutofillStore(root, binder = binder)

        assertEquals(listOf("l1", "l2"), store.openWith(dek).picks.map { it.account })

        assertEquals(3, JSONObject(copy.readText()).getInt("v"))
        assertEquals(1_700_000_000_000, copy.lastModified())
        // The picks are one line now, sealed as they now are
        assertEquals(3, JSONObject(picks.readLines().single { it.isNotBlank() }).getInt("v"))
        assertEquals(listOf("l1", "l2"), store.openWith(dek).picks.map { it.account })
    }

    @Test
    fun knowsWhenACopyNamesABinderKeyThatIsGone() {
        val copy = File(root, "main.copy")
        val store = AutofillStore(root, binder = binder)
        copy.writeText(dek.seal(emptyCopy.toByteArray()))
        assertFalse(store.binderLost())

        binder.key = null
        assertTrue(store.binderLost())
        binder.key = ByteArray(32) { 1 }
        assertTrue(store.binderLost())
        // One from before seals named a binder key is not lost, only old
        copy.writeText(sealedByAnEarlierVersion(point, emptyCopy.toByteArray()))
        assertFalse(store.binderLost())
    }

    @Test
    fun aKeystoreThatCannotSayLosesNothing() {
        File(root, "main.copy").writeText(dek.seal(emptyCopy.toByteArray()))
        val silent = object : SoftwareBinder() {
            override fun id(): ByteArray = throw IllegalStateException("Keystore unavailable")
        }

        assertFalse(AutofillStore(root, binder = silent).binderLost())
    }

    /** A key the phone lists and refuses to use. */
    private class Refusing : SoftwareBinder() {
        var broken = true
        var deleted = false

        override fun mac(data: ByteArray): ByteArray? = if (broken) throw IllegalStateException("refused") else super.mac(data)

        override fun ensure() {}

        override fun delete() {
            deleted = true
        }
    }

    @Test
    fun aBinderKeyThatGoesOnRefusingIsDeletedSoThatAnotherIsMade() {
        File(root, "main.copy").writeText(dek.seal(emptyCopy.toByteArray()))
        val refusing = Refusing()
        var time = 1_000L
        var locked = false
        val store = AutofillStore(root, binder = refusing, locked = { locked }, now = { time })

        // A locked phone, and refusals close together, change nothing
        locked = true
        repeat(5) { assertThrows(IllegalStateException::class.java) { store.repairBinder() } }
        locked = false
        time += AutofillStore.STUCK_MILLIS
        repeat(5) { assertThrows(IllegalStateException::class.java) { store.repairBinder() } }
        assertFalse(refusing.deleted)

        // One answer between starts the count again
        refusing.broken = false
        assertFalse(store.repairBinder())
        refusing.broken = true
        time += AutofillStore.STUCK_MILLIS
        assertThrows(IllegalStateException::class.java) { store.repairBinder() }
        assertThrows(IllegalStateException::class.java) { store.repairBinder() }
        assertFalse(refusing.deleted)

        time += AutofillStore.STUCK_MILLIS
        assertTrue(store.repairBinder())
        assertTrue(refusing.deleted)
    }

    @Test
    fun aPickThePhoneCannotOpenNowStaysInTheFile() {
        File(root, "main.copy").writeText(dek.seal(emptyCopy.toByteArray()))
        val picks = File(root, "main.picks")
        val lines = listOf("l1" to "a.test", "l2" to "b.test").map { (account, host) ->
            dek.seal(Pick("main", Target.web(host), account).toJson().toByteArray())
        }
        picks.writeText(lines.joinToString("") { "$it\n" })
        val refused = B64.decode(JSONObject(lines[1]).getString("epk"))
        val busy = object : SoftwareBinder() {
            override fun mac(data: ByteArray): ByteArray? =
                if (data.takeLast(refused.size).toByteArray().contentEquals(refused)) throw ProviderException("busy") else super.mac(data)
        }
        val store = AutofillStore(root, binder = busy)

        val opened = store.openWith(AutofillDek(P256.scalar(pair.private), P256.pkcs8(P256.scalar(pair.private), point), point, busy))

        assertEquals(listOf("l1"), opened.picks.map { it.account })
        assertEquals(lines, picks.readLines().filter { it.isNotBlank() })
    }

    @Test
    fun aMadePasskeyFromBeforeIsWrittenAgainWhenOpened() {
        val record = InboxRecord.parse(inbox.getJSONObject("record").toString())
        val created = File(root, "autofill/created/main/${record.credentialId}.json")
        created.parentFile!!.mkdirs()
        val passkey = linkedMapOf("credentialId" to record.credentialId, "rpId" to record.rpId, "userHandle" to record.userHandle, "userName" to record.userName)
        created.writeText(Json.write(linkedMapOf("v" to 1, "passkey" to passkey, "sealed" to sealedByAnEarlierVersion(point, record.toJson().toByteArray()))))
        val sealer = object : PasskeyStore.Sealer {
            override fun seal(plain: ByteArray): String = dek.seal(plain)

            override fun open(envelope: String): ByteArray = dek.open(envelope)
        }
        val store = PasskeyStore(root, sealer, binder)

        assertEquals(record.privateKey, store.openCreated("main").single().privateKey)

        assertEquals(3, JSONObject(JSONObject(created.readText()).getString("sealed")).getInt("v"))
        assertEquals(record.privateKey, store.openCreated("main").single().privateKey)
    }
}
