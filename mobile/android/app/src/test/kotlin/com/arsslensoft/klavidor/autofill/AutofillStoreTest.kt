package com.arsslensoft.klavidor.autofill

import com.arsslensoft.klavidor.passkeys.P256
import java.io.File
import java.nio.file.Files
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AutofillStoreTest {
    @Test
    fun aDamagedCopyLeavesTheOtherVaultsToFillFrom() {
        val pair = P256.newKeyPair()
        val point = P256.point(pair.public)
        val scalar = P256.scalar(pair.private)
        val dek = AutofillDek(scalar, P256.pkcs8(scalar, point), point, SoftwareBinder())
        val dir = Files.createTempDirectory("autofill").toFile()
        try {
            val damaged = File(dir, "broken.copy")
            damaged.writeText("not an envelope")
            // One that decrypts but doesn't read
            File(dir, "unread.copy").writeText(dek.seal("{".toByteArray()))
            File(dir, "main.copy").writeText(dek.seal("""{"v":1,"vault":"main","accounts":[]}""".toByteArray()))
            File(dir, "main.picks").writeText(dek.seal(Pick("main", Target.web("acme.test"), "l1").toJson().toByteArray()) + "\n")
            val store = AutofillStore(dir)

            assertEquals(listOf("l1"), store.openWith(dek).picks.map { it.account })

            // With none that decrypts, the key doesn't open them, which is said
            File(dir, "unread.copy").delete()
            File(dir, "main.copy").delete()
            assertThrows(Exception::class.java) { store.openWith(dek) }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aVaultWithNoLoginYetStillReadsLoginForms() {
        val dir = Files.createTempDirectory("autofill").toFile()
        try {
            File(dir, "main.copy").writeText("sealed")
            File(dir, "main.index.json").writeText("""{"v":1,"vault":"main","accounts":[]}""")
            val store = AutofillStore(dir)
            assertEquals(false, store.readsLoginForms())

            // Saving on: the first login is saved from a form, though there is none to fill
            val takes = File(dir, "main.takes.json")
            takes.writeText("""{"v":1,"passkeys":false,"logins":true}""")
            assertEquals(false, store.fillsLogins())
            assertEquals(true, store.readsLoginForms())

            // So with suggesting alone, and not with passkeys alone
            takes.writeText("""{"v":1,"passkeys":false,"suggest":true}""")
            assertEquals(true, store.readsLoginForms())
            takes.writeText("""{"v":1,"passkeys":true}""")
            assertEquals(false, store.readsLoginForms())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun picksSayANewIdOnceAndAPickForTheOldOneMadeLaterIsItsOwn() {
        val pair = P256.newKeyPair()
        val point = P256.point(pair.public)
        val scalar = P256.scalar(pair.private)
        val dek = AutofillDek(scalar, P256.pkcs8(scalar, point), point, SoftwareBinder())
        val dir = Files.createTempDirectory("autofill").toFile()
        try {
            File(dir, "main.copy").writeText(dek.seal("""{"v":1,"vault":"main","accounts":[]}""".toByteArray()))
            fun line(host: String, account: String) =
                dek.seal(Pick("main", Target.web(host), account).toJson().toByteArray()) + "\n"
            val picks = File(dir, "main.picks")
            picks.writeText(line("acme.test", "l1"))
            val store = AutofillStore(dir)

            store.renameIds("main", mapOf("l1" to "l2"))
            store.renameIds("main", mapOf("l2" to "l3"))
            assertEquals(listOf("l3"), store.openWith(dek).picks.map { it.account })

            // The old id is an item again, and a pick made for it stays its own
            picks.appendText(line("other.test", "l1"))
            assertEquals(listOf("l3", "l1"), store.openWith(dek).picks.map { it.account })
        } finally {
            dir.deleteRecursively()
        }
    }

    /** Stands in for the Keystore: reversed text behind a mark, and a lock that refuses. */
    private class Reversed(var locked: Boolean = false) : IndexSeal {
        override fun seal(text: String): String = "sealed:" + text.reversed()

        override fun isSealed(stored: String): Boolean = stored.startsWith("sealed:")

        override fun open(stored: String): String {
            if (!stored.startsWith("sealed:")) return stored
            check(!locked) { "locked" }
            return stored.removePrefix("sealed:").reversed()
        }
    }

    @Test
    fun theFilesThatNameAccountsAreSealedAndOpenToNothingWhileThePhoneIsLocked() {
        val dir = Files.createTempDirectory("autofill").toFile()
        try {
            File(dir, "main.copy").writeText("sealed")
            val index = """{"v":1,"vault":"main","accounts":[{"id":"a1","issuer":"Acme","domains":["acme.test"]}]}"""
            // As an earlier version left it, in the clear: still read
            File(dir, "main.index.json").writeText(index)
            val seal = Reversed()
            val store = AutofillStore(dir, seal)
            assertEquals(listOf("a1"), store.suggestions().first.map { it.id })

            File(dir, "main.index.json").writeText(seal.seal(index))
            assertEquals(listOf("a1"), store.suggestions().first.map { it.id })
            assertEquals(false, File(dir, "main.index.json").readText().contains("acme"))

            seal.locked = true
            // The next request's store, which has opened nothing
            val later = AutofillStore(dir, seal)
            assertEquals(emptyList<String>(), later.suggestions().first.map { it.id })
            assertEquals(false, later.fillsLogins())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun indexesAnEarlierVersionLeftInTheClearAreSealedWithoutOpeningAVault() {
        val dir = Files.createTempDirectory("autofill").toFile()
        try {
            val index = """{"v":1,"vault":"main","accounts":[{"id":"a1","issuer":"Acme","domains":["acme.test"]}]}"""
            val seal = Reversed()
            File(dir, "main.index.json").writeText(index)
            File(dir, "main.picks.json").writeText("""{"v":1,"picks":[]}""")
            File(dir, "0123456789ab.index.json").writeText(seal.seal(index))

            AutofillStore(dir, seal).sealNamed()

            assertEquals(seal.seal(index), File(dir, "main.index.json").readText())
            assertEquals(seal.seal("""{"v":1,"picks":[]}"""), File(dir, "main.picks.json").readText())
            assertEquals(seal.seal(index), File(dir, "0123456789ab.index.json").readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    /** A software key in the Keystore's place. */
    private class SoftwareIndexSeal(var key: SecretKey?, locked: () -> Boolean) : AesIndexSeal(locked) {
        var deleted = 0

        override fun key(create: Boolean): SecretKey {
            key?.let { return it }
            check(create) { "No index key" }
            return SecretKeySpec(ByteArray(32) { 7 }, "AES").also { key = it }
        }

        override fun delete() {
            deleted++
            key = null
        }
    }

    @Test
    fun anIndexKeyThatStopsWorkingIsMadeAgainOnlyOnAnUnlockedPhone() {
        // AES takes no key of five bytes, so every use of this one fails
        val broken = SecretKeySpec(ByteArray(5), "AES")
        var locked = true
        val seal = SoftwareIndexSeal(broken) { locked }

        assertThrows(Exception::class.java) { seal.seal("index") }
        assertEquals(0, seal.deleted)

        locked = false
        val sealed = seal.seal("index")
        assertEquals(1, seal.deleted)
        assertEquals("index", seal.open(sealed))
    }
}
