package com.arsslensoft.klavidor.passwords

import com.arsslensoft.klavidor.autofill.Bound
import com.arsslensoft.klavidor.autofill.BoundSeal
import com.arsslensoft.klavidor.autofill.SoftwareBinder
import com.arsslensoft.klavidor.autofill.fixture
import com.arsslensoft.klavidor.passkeys.B64
import com.arsslensoft.klavidor.passkeys.Inbox
import com.arsslensoft.klavidor.passkeys.P256
import com.arsslensoft.klavidor.passkeys.PasskeyStore
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private fun hex(text: String) = ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** A record of test/fixtures/passkeys/logins.json, as Kotlin builds it. */
private fun recordOf(o: JSONObject): LoginRecord {
    fun optional(key: String): String? = (o.opt(key) as? String)?.ifEmpty { null }
    return when (o.getString("kind")) {
        "login" -> LoginRecord.Saved(
            id = o.getString("id"),
            name = o.getString("name"),
            username = optional("username"),
            password = o.getString("password"),
            site = optional("site"),
            app = o.optJSONObject("app")?.let { InboxApp(it.getString("package"), it.getString("cert")) },
            generated = o.getBoolean("generated"),
            at = o.getLong("at"),
        )
        else -> LoginRecord.Generated(o.getString("password"), optional("site"), o.getLong("at"))
    }
}

// openspec: add-passwords, task 5.5
class LoginInboxTest {
    private val passkeys = JSONObject(fixture("passkeys/passkeys.json").readText()).getJSONObject("inbox")
    private val inboxKey = passkeys.getJSONObject("key")
    private val ephemeral = passkeys.getJSONObject("ephemeral")
    private val recipient = B64.decode(inboxKey.getString("point"))
    private val root: File = Files.createTempDirectory("logins").toFile()

    @After
    fun cleanUp() {
        root.deleteRecursively()
    }

    private val binder = SoftwareBinder()

    /** Opens a login file of an earlier version with the fixture's inbox key. */
    private fun openOld(file: String): String {
        val o = JSONObject(file)
        val epk = B64.decode(o.getString("epk"))
        val shared = P256.sharedSecret(P256.privateKey(B64.decode(inboxKey.getString("privateKey"))), epk)
        val key = Inbox.hkdf(shared, salt = epk + recipient, info = "kemlock-login-inbox-v1".toByteArray())
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, B64.decode(o.getString("nonce"))))
            String(doFinal(B64.decode(o.getString("ct"))))
        }
    }

    private fun open(file: String): String =
        String(BoundSeal.open(P256.privateKey(B64.decode(inboxKey.getString("privateKey"))), recipient, file, LoginInbox.INFO, 2, binder))

    @Test
    fun writesEveryRecordAsDartDid() {
        val cases = JSONObject(fixture("passkeys/logins.json").readText()).getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            assertEquals(case.getString("name"), openOld(case.getString("file")), recordOf(case.getJSONObject("record")).toJson())
        }
        assertEquals(3, cases.length())
    }

    @Test
    fun sealsARecordToTheFixedFile() {
        val first = JSONObject(fixture("passkeys/logins.json").readText()).getJSONArray("cases").getJSONObject(0)
        val key = P256.privateKey(B64.decode(ephemeral.getString("privateKey"))) to B64.decode(ephemeral.getString("point"))

        val sealed = LoginInbox.seal(recordOf(first.getJSONObject("record")), recipient, binder, key, Bound.nonce("login"))

        assertEquals(Bound.file("login"), sealed)
    }

    @Test
    fun savesALoginFileToTheVaultsInboxBesideItsPasskeys() {
        val store = PasskeyStore(root, binder = binder)
        store.setInboxKey("main", recipient)
        val record = LoginRecord.Saved("5f0c9a8e", "larkspur.example", "ada@example.org", "hunter2", "larkspur.example", null, false, 1795300000000)

        val name = store.saveLogin("main", record)

        assertTrue(name, Regex("^login-[0-9a-f-]{36}\\.json$").matches(name))
        val (listed, content) = store.readInbox("main").single()
        assertEquals(name, listed)
        assertEquals(record.toJson(), open(content))
        // Sealed afresh each time: no two files share an ephemeral key
        assertFalse(content == LoginInbox.seal(record, recipient, binder))
        assertFalse(record.toString().contains("hunter2"))
    }

    @Test(expected = IllegalStateException::class)
    fun savesNothingForAVaultWithoutAnInboxKey() {
        PasskeyStore(root, binder = binder).saveLogin("main", LoginRecord.Generated("x", null, 1))
    }
}
