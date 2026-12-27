package com.arsslensoft.klavidor.autofill

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Deletes [files], folders with what is in them, and says whether nothing of them is left. Deleting fails without a word,
 * and an erase has to know.
 */
internal fun removedAll(vararg files: File): Boolean {
    files.forEach { it.deleteRecursively() }
    return files.none { it.exists() }
}

/**
 * The files autofill reads, in `noBackupFilesDir/autofill`, out of Android's backups: the keys
 * they're sealed to stay on this phone, so a restored copy could never be opened.
 *
 * For each vault:
 * - `<vault>.copy`: the copy the app wrote, sealed to [AutofillKey].
 * - `<vault>.index.json`: ids, issuers and domains, while the vault names services in suggestions. It and
 *   `<vault>.picks.json` are sealed under [IndexSeal], which suggestions open with no prompt.
 * - `<vault>.picks`: the remembered picks, sealed a line each as they are appended, without opening the others, and
 *   gathered into one line when next opened, which spares the binder key a call a pick.
 * - `<vault>.picks.json`: the same picks without the DEK, for suggestions: a code's only beside an index that names
 *   accounts, a login's beside one that holds the logins.
 * - `<vault>.nocodes`: empty, beside a copy that holds passkeys and no codes.
 * - `<vault>.index.json` also names the vault's cards (name, brand, last four digits) and identities (name) while
 *   they are on; their details are in the copy alone.
 * - `breached.json`: the domains of sites whose breach took passwords, for the warning at fill time ([BreachedSites]).
 * - `<vault>.takes.json`: what the app lets the phone do with the vault besides filling it
 *   ([VaultTakes]): save passkeys, save logins, suggest passwords. A vault written before passwords
 *   has none, and its inbox key means passkeys alone.
 *
 * While a vault's passkeys are on, its copy and index hold them too, and `created/<vault>` the
 * passkeys the provider made since ([com.arsslensoft.klavidor.passkeys.PasskeyStore]); while its passwords
 * are on, its logins, with their passwords in the copy alone.
 */
@RequiresApi(Build.VERSION_CODES.O)
class AutofillStore internal constructor(
    private val dir: File,
    private val seal: IndexSeal = IndexSeal.Clear,
    private val binder: SealBinder = KeystoreSealBinder,
    private val locked: () -> Boolean = { false },
    private val now: () -> Long = System::currentTimeMillis,
) {
    constructor(context: Context) : this(
        File(context.noBackupFilesDir, "autofill"),
        KeystoreIndexSeal { isLocked(context) },
        locked = { isLocked(context) },
    )

    // What this store has opened, by what it was sealed as: one fill request reads each index several times, and a
    // store lasts no longer than one
    private val opened = ConcurrentHashMap<String, String>()

    /** The text of a file that names accounts; null when there is none, or it can't be opened (the phone is locked). */
    private fun readNamed(file: File): String? = if (!file.exists()) {
        null
    } else {
        runCatching {
            val stored = file.readText()
            opened[stored] ?: seal.open(stored).also { opened[stored] = it }
        }.getOrNull()
    }

    /** Seals the files that name accounts which an earlier version wrote in the clear. It takes no vault's key. */
    fun sealNamed() {
        dir.listFiles().orEmpty().filter { it.name.endsWith(INDEX) || it.name.endsWith(PLAIN_PICKS) }.forEach { file ->
            // One that fails is tried again at the next start, and written sealed when its vault is opened
            runCatching {
                val stored = file.readText()
                if (!seal.isSealed(stored)) writeNamed(file, stored)
            }
        }
    }

    private fun file(vault: String, suffix: String): File {
        require(validVault.matches(vault)) { "Not a vault id: $vault" }
        return File(dir, "$vault$suffix")
    }

    /** The vaults that have a copy. */
    fun vaults(): List<String> = dir.listFiles()?.map { it.name }?.filter { it.endsWith(COPY) }?.map { it.removeSuffix(COPY) }?.sorted().orEmpty()

    fun hasCopies(): Boolean = vaults().isNotEmpty()

    /** Whether any vault's copy has codes to fill: not one written for its passkeys or logins alone. */
    fun fillsCodes(): Boolean = vaults().any { !file(it, NO_CODES).exists() }

    /** Whether any vault fills passwords: its index holds its logins while its passwords are on. */
    fun fillsLogins(): Boolean = vaults().any { vault ->
        readNamed(file(vault, INDEX))?.let { CopyFormat.holdsLogins(it) } == true
    }

    /**
     * Whether a login form is worth reading: a vault fills passwords, or saves the ones forms send or
     * suggests new ones, which a vault with no login yet does too, or it could never take its first.
     */
    fun readsLoginForms(): Boolean = fillsLogins() || vaults().any { takesLogins(it) || suggestsPasswords(it) }

    /** Whether any vault's index holds cards to offer on payment forms. */
    fun fillsCards(): Boolean = vaults().any { vault ->
        readNamed(file(vault, INDEX))?.let { FormFormat.holdsCards(it) } == true
    }

    /** Whether any vault's index holds identities to offer on contact and address forms. */
    fun fillsIdentities(): Boolean = vaults().any { vault ->
        readNamed(file(vault, INDEX))?.let { FormFormat.holdsIdentities(it) } == true
    }

    /** Whether the phone may save the cards and identities forms send to [vault], given it has an inbox key. */
    fun takesForms(vault: String): Boolean = takes(vault)?.forms ?: false

    /** What the app lets the phone do with [vault]; null for a vault written before passwords, or with no copy. */
    fun takes(vault: String): VaultTakes? = file(vault, TAKES).takeIf { it.exists() }?.let { VaultTakes.parse(it.readText()) }

    /**
     * Whether the phone may save [vault]'s passkeys, given it has an inbox key: as the app said,
     * or, for a vault written before passwords, always, since its inbox key meant passkeys alone.
     */
    fun takesPasskeys(vault: String): Boolean = takes(vault)?.passkeys ?: true

    /** Whether the phone may save the logins forms send to [vault], given it has an inbox key. */
    fun takesLogins(vault: String): Boolean = takes(vault)?.logins ?: false

    /** Whether a strong password is suggested on [vault]'s sign-up forms. */
    fun suggestsPasswords(vault: String): Boolean = takes(vault)?.suggest ?: false

    /** When the app last wrote [vault]'s copy, which it does each time the vault is opened, or null for none. */
    fun lastWritten(vault: String): Long? = file(vault, COPY).takeIf { it.exists() }?.lastModified()

    /** Whether the hardware key and its wrapped DEK are present and still valid, and the binder key the copies name. */
    fun isValid(): Boolean = AutofillKey.isValid(dir) && !binderLost()

    /** Whether a vault's copy names a binder key this phone no longer holds. A Keystore that can't say now says nothing. */
    fun binderLost(): Boolean = vaults().any { vault -> runCatching { BoundSeal.lost(file(vault, COPY).readText(), binder) }.getOrDefault(false) }

    /**
     * Deletes a binder key that the phone lists and has stopped taking, as one can after a system update, so that
     * [ensureKey] drops the copies sealed under it and the next seal makes another. True when copies go with it. It has
     * stopped once it refused [STUCK_REFUSALS] times over [STUCK_MILLIS], on an unlocked phone and with no answer
     * between; until then, and for a refusal that may pass, this throws what the key threw and nothing is dropped.
     */
    internal fun repairBinder(): Boolean {
        binder.ensure()
        val refusals = File(dir, BINDER_REFUSED)
        try {
            binder.probe()
        } catch (failure: Exception) {
            if (locked() || passing(failure)) throw failure
            val kept = runCatching { refusals.readText().split(' ').map(String::toLong) }.getOrNull()
            val since = kept?.getOrNull(0)?.takeIf { it <= now() } ?: now()
            val count = (kept?.getOrNull(1) ?: 0) + 1
            if (count < STUCK_REFUSALS || now() - since < STUCK_MILLIS) {
                dir.mkdirs()
                refusals.writeText("$since $count")
                throw failure
            }
            val copies = hasCopies()
            binder.delete()
            refusals.delete()
            return copies
        }
        refusals.delete()
        return false
    }

    /** A failure the Keystore itself says may pass, which it says from Android 13. */
    private fun passing(failure: Throwable): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
        generateSequence(failure) { it.cause }.any { it is android.security.KeyStoreException && it.isTransientFailure }

    /** Ensures a valid hardware key and wrapped DEK exist, wiping stale copies first if invalidated. */
    fun ensureKey() {
        if (!isValid()) {
            // What stays of the old files opens with no key, and doesn't keep a new one from being made
            removeAll()
            AutofillKey.create(dir)
        }
    }

    /** Initializes a `CryptoObject` decrypt cipher for the hardware key. */
    fun decrypter(): Cipher = AutofillKey.decrypter()

    /** Unwraps the single DEK using the `CryptoObject`-authorized [cipher]. */
    fun unlockDek(cipher: Cipher): AutofillDek = AutofillKey.unlockDek(dir, cipher)

    /**
     * Seals [copy] to the DEK public key, making the hardware key and DEK first, and writes it with
     * [index], or removes the index, and with [takes], or removes them for an app that sent none. True when the binder
     * key had to be made again, so that the copies of other vaults are gone until those are opened.
     */
    fun writeVault(vault: String, copy: String, index: String?, takes: VaultTakes? = null): Boolean {
        val refilled = repairBinder()
        ensureKey()
        dir.mkdirs()
        // Sealed before anything is written, so a Keystore that refuses leaves the vault's files as they were
        val sealedIndex = index?.let { seal.seal(it) }
        writeAtomically(file(vault, COPY), AutofillKey.seal(dir, copy.toByteArray()))
        // Marks a copy for passkeys alone, which the code service leaves out; one from before passkeys has no mark
        val noCodes = file(vault, NO_CODES)
        if (CopyFormat.fillsCodes(copy)) noCodes.delete() else noCodes.writeText("")
        if (index == null) {
            file(vault, INDEX).delete()
            file(vault, PLAIN_PICKS).delete()
        } else {
            writeAtomically(file(vault, INDEX), sealedIndex!!)
            keepNamedPicks(vault, copy, index)
        }
        if (takes == null) file(vault, TAKES).delete() else writeAtomically(file(vault, TAKES), takes.toJson())
        return refilled
    }

    /** Removes the vault's files; false when one is still there. */
    fun removeVault(vault: String): Boolean =
        removedAll(*listOf(COPY, INDEX, PICKS, PLAIN_PICKS, NO_CODES, TAKES, RENAMES).map { file(vault, it) }.toTypedArray())

    /**
     * Items of [vault] were given new ids, old to new. The sealed picks can't be rewritten without the key, so the ids
     * are kept, in the clear as they name nothing but themselves, until the picks are next opened and say the new ones
     * ([openWith]).
     */
    fun renameIds(vault: String, ids: Map<String, String>) {
        dir.mkdirs()
        if (file(vault, PICKS).exists()) {
            // A pick not rewritten yet names its item by the oldest id, so what is kept for that one stands
            val all = ids + renames(vault).mapValues { ids[it.value] ?: it.value }
            writeAtomically(file(vault, RENAMES), JSONObject(all).toString())
        }
        val plain = file(vault, PLAIN_PICKS)
        val stored = readNamed(plain) ?: return
        runCatching {
            val picks = CopyFormat.parsePlainPicks(vault, stored)
            writeNamed(plain, CopyFormat.plainPicks(picks.map { it.copy(account = ids[it.account] ?: it.account) }))
        }
    }

    private fun renames(vault: String): Map<String, String> = runCatching {
        val json = JSONObject(file(vault, RENAMES).readText())
        json.keys().asSequence().associateWith { json.getString(it) }
    }.getOrDefault(emptyMap())

    /** Every vault's files and the key, which goes even when a file stays; false when one is still there. */
    fun removeAll(): Boolean {
        val gone = removedAll(dir)
        AutofillKey.delete()
        runCatching { seal.delete() }
        return gone
    }

    /** What suggestions may show before biometrics: the indexes and their plain picks. */
    fun suggestions(): Pair<List<IndexAccount>, List<Pick>> {
        val accounts = mutableListOf<IndexAccount>()
        val picks = mutableListOf<Pick>()
        for (vault in vaults()) {
            val index = readNamed(file(vault, INDEX)) ?: continue
            try {
                accounts += CopyFormat.parseIndex(index)
                readNamed(file(vault, PLAIN_PICKS))?.let { picks += CopyFormat.parsePlainPicks(vault, it) }
            } catch (_: Exception) {
                // Another version's index: the app writes it again when opened.
            }
        }
        return accounts to picks
    }

    /** What every vault's copy and picks hold, once opened. */
    class Opened(
        val accounts: List<CopyAccount>,
        val logins: List<LoginEntry>,
        val picks: List<Pick>,
        val cards: List<CardEntry> = emptyList(),
        val identities: List<IdentityEntry> = emptyList(),
    )

    /** Every vault's copy and picks, opened using a `CryptoObject`-authorized [cipher] off the main thread. */
    fun open(cipher: Cipher): Opened = unlockDek(cipher).use { dek -> openWith(dek) }

    /**
     * Every vault's copy and picks, opened with [dek], compacting any duplicate or oversized `.picks` files, and saying in
     * them the new ids of items given one. A copy that won't open is left out; when none of them decrypts, the key doesn't
     * open them and its error is thrown.
     */
    fun openWith(dek: AutofillDek): Opened {
        val accounts = mutableListOf<CopyAccount>()
        val logins = mutableListOf<LoginEntry>()
        val picks = mutableListOf<Pick>()
        val cards = mutableListOf<CardEntry>()
        val identities = mutableListOf<IdentityEntry>()
        var decrypted = false
        var failure: Exception? = null
        for (vault in vaults()) {
            // One vault's damaged copy mustn't stop AutoFill for the others
            val copy = try {
                openedCopy(vault, dek)
            } catch (e: Exception) {
                failure = e
                continue
            }
            decrypted = true
            try {
                // All read before any is added, so a copy that fails halfway adds nothing
                val codes = CopyFormat.parseCopy(copy)
                val passwords = CopyFormat.parseLogins(copy)
                val payments = FormFormat.parseCards(copy)
                val people = FormFormat.parseIdentities(copy)
                accounts += codes
                logins += passwords
                cards += payments
                identities += people
            } catch (_: Exception) {
                continue
            }
            picks += openedPicks(vault, dek)
        }
        if (!decrypted) failure?.let { throw it }
        return Opened(accounts, logins, picks, cards, identities)
    }

    /** [vault]'s copy; one an earlier version sealed is written again, sealed as copies now are, and keeps its date. */
    private fun openedCopy(vault: String, dek: AutofillDek): String {
        val target = file(vault, COPY)
        val stored = target.readText()
        val plain = dek.open(stored)
        if (AutofillEnvelope.isOld(stored)) {
            runCatching {
                val written = target.lastModified()
                val sealed = dek.seal(plain)
                // Not over a copy the app wrote meanwhile
                if (target.readText() == stored) {
                    writeAtomically(target, sealed)
                    target.setLastModified(written)
                }
            }
        }
        return String(plain)
    }

    /**
     * [vault]'s remembered picks, compacted, saying the new ids of items given one. The file is written again when
     * that changed it, when it held several lines, which become one, or when an earlier version sealed it; never
     * while a line didn't open for a reason that may pass, which would drop it.
     */
    private fun openedPicks(vault: String, dek: AutofillDek): List<Pick> {
        val sealed = file(vault, PICKS)
        if (!sealed.exists()) return emptyList()
        val lines = sealed.readLines().filter { it.isNotBlank() }
        var waiting = false
        val decoded = lines.flatMap { line ->
            try {
                picksIn(vault, String(dek.open(line)))
            } catch (e: Exception) {
                if (!ofTheSeal(e)) waiting = true
                emptyList()
            }
        }
        val renamed = renames(vault)
        val compacted = compactPicks(decoded.map { it.copy(account = renamed[it.account] ?: it.account) })
        val changed = renamed.isNotEmpty() || compacted.size < decoded.size || lines.size > 1 || (decoded.isEmpty() && lines.isNotEmpty()) ||
            lines.any { AutofillEnvelope.isOld(it) }
        if (changed && !waiting) {
            runCatching {
                if (compacted.isEmpty()) {
                    sealed.delete()
                } else {
                    writeAtomically(sealed, dek.seal(picksText(compacted).toByteArray()) + "\n")
                }
                // The picks say the new ids now. Kept, the ids would send a pick made later for an old one, which
                // may be an item again, to the other item
                if (renames(vault) == renamed) file(vault, RENAMES).delete()
            }
        }
        return compacted
    }

    /** Whether [failure] says the line itself opens no more, not that the phone couldn't open it now. */
    private fun ofTheSeal(failure: Exception): Boolean = failure is BinderLostException || failure is BadPaddingException ||
        failure is JSONException || failure is UnsupportedFormatException || failure is IllegalArgumentException

    /** One pick as [Pick.toJson] writes it, or several under `picks`. */
    private fun picksText(picks: List<Pick>): String = picks.singleOrNull()?.toJson()
        ?: JSONObject().put("picks", JSONArray(picks.map { JSONObject(it.toJson()) })).toString()

    private fun picksIn(vault: String, text: String): List<Pick> {
        val many = JSONObject(text).optJSONArray("picks") ?: return listOfNotNull(Pick.parse(vault, text))
        return (0 until many.length()).mapNotNull { Pick.parse(vault, many.getJSONObject(it).toString()) }
    }

    /** The passkeys of every vault's index, without keys: what the passkey provider offers before biometrics. */
    fun indexPasskeys(): List<PasskeyEntry> = vaults().flatMap { vault ->
        val index = readNamed(file(vault, INDEX))
        try {
            if (index != null) CopyFormat.parsePasskeys(index) else emptyList()
        } catch (_: Exception) {
            // Another version's index: the app writes it again when opened.
            emptyList()
        }
    }

    /** The logins of every vault's index, without passwords: what suggestions name before biometrics. */
    fun indexLogins(): List<LoginEntry> = vaults().flatMap { vault ->
        val index = readNamed(file(vault, INDEX))
        try {
            if (index != null) CopyFormat.parseLogins(index) else emptyList()
        } catch (_: Exception) {
            // Another version's index: the app writes it again when opened.
            emptyList()
        }
    }

    /** The cards of every vault's index, without numbers: what suggestions name before biometrics. */
    fun indexCards(): List<CardEntry> = vaults().flatMap { vault ->
        val index = readNamed(file(vault, INDEX))
        try {
            if (index != null) FormFormat.parseCards(index) else emptyList()
        } catch (_: Exception) {
            // Another version's index: the app writes it again when opened.
            emptyList()
        }
    }

    /** The identities of every vault's index, by name alone. */
    fun indexIdentities(): List<IdentityEntry> = vaults().flatMap { vault ->
        val index = readNamed(file(vault, INDEX))
        try {
            if (index != null) FormFormat.parseIdentities(index) else emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    /** The domains of the sites a breach took passwords from, as the app last wrote them; none before it did. */
    fun breachedSites(): BreachedSites = BreachedSites.read(File(dir, BREACHED))

    /** Keeps [domains], the breach list's, for the warning at fill time. Public data, so in the clear. */
    fun writeBreachedSites(domains: List<String>) {
        dir.mkdirs()
        writeAtomically(File(dir, BREACHED), BreachedSites.toJson(domains))
    }

    /** The passkeys of [vault]'s copy, with their keys, opened with [dek]. */
    fun openPasskeys(vault: String, dek: AutofillDek): List<PasskeyEntry> {
        val copy = file(vault, COPY)
        if (!copy.exists()) return emptyList()
        return CopyFormat.parsePasskeys(openedCopy(vault, dek))
    }

    /**
     * Keeps in the clear only the picks [index] may name: all of them while it names accounts; while
     * it holds logins alone, a login's, not a code's, whose ids [copy] holds; none otherwise.
     */
    private fun keepNamedPicks(vault: String, copy: String, index: String) {
        val plain = file(vault, PLAIN_PICKS)
        when {
            // Kept, and sealed now when an earlier version wrote them in the clear
            CopyFormat.namesAccounts(index) -> readNamed(plain)?.let { writeNamed(plain, it) }
            // An index for passkeys alone: the vault no longer names services, so its picks stay sealed
            !CopyFormat.holdsLogins(index) || !plain.exists() -> plain.delete()
            else -> try {
                val codes = CopyFormat.parseCopy(copy).map { it.id }.toSet()
                val stored = checkNotNull(readNamed(plain))
                val kept = CopyFormat.parsePlainPicks(vault, stored).filter { it.account !in codes }
                if (kept.isEmpty()) plain.delete() else writeNamed(plain, CopyFormat.plainPicks(kept))
            } catch (_: Exception) {
                plain.delete()
            }
        }
    }

    /**
     * Remembers [pick], sealed, and in the clear too while its vault names it in suggestions: a
     * code's while the vault names services, a [login]'s while its passwords are on. Bounds the
     * file to the most recent [MAX_PICKS] entries so `.picks` cannot grow unbounded.
     */
    fun remember(pick: Pick, login: Boolean = false) {
        dir.mkdirs()
        val picksFile = file(pick.vault, PICKS)
        val existing = if (picksFile.exists()) picksFile.readLines().filter { it.isNotBlank() } else emptyList()
        val nextLine = AutofillKey.seal(dir, pick.toJson().toByteArray())
        val trimmed = (existing + nextLine).takeLast(MAX_PICKS)
        writeAtomically(picksFile, trimmed.joinToString("\n", postfix = "\n"))
        val index = readNamed(file(pick.vault, INDEX)) ?: return
        if (!CopyFormat.namesAccounts(index) && !(login && CopyFormat.holdsLogins(index))) return
        val plain = file(pick.vault, PLAIN_PICKS)
        val known = try {
            readNamed(plain)?.let { CopyFormat.parsePlainPicks(pick.vault, it) } ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
        writeNamed(plain, CopyFormat.plainPicks(compactPicks(known + pick)))
    }

    private fun writeNamed(target: File, text: String) = writeAtomically(target, seal.seal(text))

    private fun writeAtomically(target: File, text: String) {
        val temp = File(target.parentFile, "${target.name}.tmp")
        temp.writeText(text)
        if (!temp.renameTo(target)) {
            temp.delete()
            throw java.io.IOException("Couldn't write ${target.name}")
        }
    }

    companion object {
        const val MAX_PICKS = 200
        private const val COPY = ".copy"
        private const val INDEX = ".index.json"
        private const val PICKS = ".picks"
        private const val PLAIN_PICKS = ".picks.json"
        private const val NO_CODES = ".nocodes"
        private const val TAKES = ".takes.json"
        private const val RENAMES = ".renames.json"
        private const val BREACHED = "breached.json"
        private const val BINDER_REFUSED = "binder.refused"
        internal const val STUCK_REFUSALS = 3
        internal const val STUCK_MILLIS = 10 * 60 * 1000L
        private val validVault = Regex("^[A-Za-z0-9_-]{1,64}$")

        /** Whether the phone is locked, which is also what a phone that can't say counts as. */
        private fun isLocked(context: Context): Boolean = context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false

        /** Deduplicates [picks] by `(target, account)` keeping the newest occurrence, capped at [limit]. */
        fun compactPicks(picks: List<Pick>, limit: Int = MAX_PICKS): List<Pick> {
            val latest = LinkedHashMap<Pair<Target, String>, Pick>()
            for (pick in picks) {
                val key = pick.target to pick.account
                latest.remove(key)
                latest[key] = pick
            }
            val list = latest.values.toList()
            return if (list.size > limit) list.takeLast(limit) else list
        }
    }
}
