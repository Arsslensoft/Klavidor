package com.arsslensoft.klavidor.callverify

import android.content.Context
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin 6-digit RFC 6238 TOTP (HMAC-SHA1) and deterministic 2-word spoken
 * code derivation (HMAC-SHA256) matching `klavidor-core/lib/features/safe_codes/safe_code_otp.dart`
 * byte for byte.
 */
object SafeCodeOtp {
    private val WORDS_DOMAIN = "kemlock-safe-words-v1".toByteArray(Charsets.UTF_8)
    const val ROLLOVER_GRACE_SECONDS = 45
    const val COMPAT_PERIOD = 30

    @Volatile
    private var cachedWordlist: List<String>? = null

    data class Snapshot(
        val digits: String,
        val formattedDigits: String,
        val words: Pair<String, String>?,
        val formattedWords: String?,
        val secondsRemaining: Int,
        val period: Int,
        val previousDigits: String?,
        val previousWords: String?,
    )

    fun counter(period: Int, nowSec: Long, offset: Int = 0): Long {
        if (period <= 0) return 0L
        return Math.floorDiv(nowSec, period.toLong()) + offset.toLong()
    }

    fun elapsedSeconds(period: Int, nowSec: Long): Int {
        if (period <= 0) return 0
        return Math.floorMod(nowSec, period.toLong()).toInt()
    }

    fun secondsRemaining(period: Int, nowSec: Long): Int {
        if (period <= 0) return 0
        return period - elapsedSeconds(period, nowSec)
    }

    fun showPrevious(period: Int, nowSec: Long): Boolean {
        if (period <= 0) return false
        if (period <= COMPAT_PERIOD) return true
        return elapsedSeconds(period, nowSec) < ROLLOVER_GRACE_SECONDS
    }

    /** Standard RFC 6238 6-digit TOTP (HMAC-SHA1). */
    fun digitsAt(key: ByteArray, period: Int, nowSec: Long, offset: Int = 0): String {
        if (period <= 0 || key.isEmpty()) return "------"
        val c = counter(period, nowSec, offset)
        val mac = hmac("HmacSHA1", key, ByteBuffer.allocate(8).putLong(c).array())
        val o = mac.last().toInt() and 0x0f
        val value = (
            ((mac[o].toInt() and 0x7f) shl 24) or
                ((mac[o + 1].toInt() and 0xff) shl 16) or
                ((mac[o + 2].toInt() and 0xff) shl 8) or
                (mac[o + 3].toInt() and 0xff)
            ).toLong()
        return (value % 1_000_000L).toString().padStart(6, '0')
    }

    fun formatDigits(digits: String): String =
        if (digits.length == 6) "${digits.substring(0, 3)} ${digits.substring(3)}" else digits

    /**
     * Derives two distinct, uniformly distributed word indices in `[0, wordlistSize)`
     * using domain-separated HMAC-SHA256 with unbiased rejection sampling.
     */
    fun wordIndices(key: ByteArray, counter: Long, wordlistSize: Int): Pair<Int, Int> {
        require(wordlistSize >= 2) { "wordlistSize must be at least 2" }
        val maxUint32 = 0x100000000L
        val limitFirst = maxUint32 - (maxUint32 % wordlistSize.toLong())
        val secondRange = (wordlistSize - 1).toLong()
        val limitSecond = maxUint32 - (maxUint32 % secondRange)

        var first: Int? = null
        for (block in 0 until 256) {
            val mac = wordsMac(key, counter, block)
            val buf = ByteBuffer.wrap(mac)
            for (i in 0 until 8) {
                val draw = buf.int.toLong() and 0xffffffffL
                if (first == null) {
                    if (draw < limitFirst) {
                        first = (draw % wordlistSize.toLong()).toInt()
                    }
                } else if (draw < limitSecond) {
                    val raw = (draw % secondRange).toInt()
                    val second = if (raw >= first) raw + 1 else raw
                    return Pair(first, second)
                }
            }
        }
        throw IllegalStateException("Unable to derive Safe Code words after 256 HMAC blocks")
    }

    fun wordsAt(key: ByteArray, period: Int, nowSec: Long, wordlist: List<String>, offset: Int = 0): Pair<String, String>? {
        if (period <= 0 || key.isEmpty() || wordlist.size < 2) return null
        val c = counter(period, nowSec, offset)
        val (a, b) = wordIndices(key, c, wordlist.size)
        return Pair(wordlist[a], wordlist[b])
    }

    fun formatWords(words: Pair<String, String>): String = "${words.first} · ${words.second}"

    fun snapshotAt(key: ByteArray, period: Int, nowSec: Long, wordlist: List<String>): Snapshot {
        val digits = digitsAt(key, period, nowSec)
        val words = wordsAt(key, period, nowSec, wordlist)
        val includePrev = showPrevious(period, nowSec)
        val prevDigits = if (includePrev) formatDigits(digitsAt(key, period, nowSec, offset = -1)) else null
        val prevWords = if (includePrev) wordsAt(key, period, nowSec, wordlist, offset = -1)?.let(::formatWords) else null
        return Snapshot(
            digits = digits,
            formattedDigits = formatDigits(digits),
            words = words,
            formattedWords = words?.let(::formatWords),
            secondsRemaining = secondsRemaining(period, nowSec),
            period = period,
            previousDigits = prevDigits,
            previousWords = prevWords,
        )
    }

    fun parseEffWordlist(text: String): List<String> {
        val out = ArrayList<String>(7776)
        text.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (line.isEmpty()) return@forEach
            val tab = line.lastIndexOf('\t')
            val word = (if (tab >= 0) line.substring(tab + 1) else line).trim()
            if (word.isNotEmpty()) out.add(word)
        }
        return out
    }

    /** Loads the bundled EFF wordlist directly from Flutter's assets without duplicating it in APK. */
    fun loadWordlist(context: Context): List<String> {
        cachedWordlist?.let { return it }
        val loaded = try {
            context.assets.open("flutter_assets/assets/data/eff_large_wordlist.txt").bufferedReader(Charsets.UTF_8).use {
                parseEffWordlist(it.readText())
            }
        } catch (_: Exception) {
            emptyList()
        }
        if (loaded.size >= 2) cachedWordlist = loaded
        return loaded
    }

    private fun wordsMac(key: ByteArray, counter: Long, block: Int): ByteArray {
        val domainLen = WORDS_DOMAIN.size
        val msg = ByteArray(domainLen + 8 + if (block == 0) 0 else 1)
        System.arraycopy(WORDS_DOMAIN, 0, msg, 0, domainLen)
        var rest = counter
        for (i in 7 downTo 0) {
            msg[domainLen + i] = (rest and 0xffL).toByte()
            rest = rest ushr 8
        }
        if (block != 0) {
            msg[domainLen + 8] = (block and 0xff).toByte()
        }
        return hmac("HmacSHA256", key, msg)
    }

    private fun hmac(algorithm: String, key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(key, algorithm))
        return mac.doFinal(message)
    }
}
