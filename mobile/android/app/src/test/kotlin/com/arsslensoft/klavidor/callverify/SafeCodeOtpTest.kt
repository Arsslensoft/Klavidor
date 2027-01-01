package com.arsslensoft.klavidor.callverify

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeCodeOtpTest {
    private val rfcKey = "12345678901234567890".toByteArray(Charsets.US_ASCII)

    @Test
    fun matchesRfc6238SixDigitVectors() {
        assertEquals("287082", SafeCodeOtp.digitsAt(rfcKey, 30, 59L))
        assertEquals("081804", SafeCodeOtp.digitsAt(rfcKey, 30, 1111111109L))
        assertEquals("005924", SafeCodeOtp.digitsAt(rfcKey, 30, 1234567890L))
        assertEquals("287 082", SafeCodeOtp.formatDigits("287082"))
    }

    @Test
    fun matchesDartGoldenWordVectors() {
        // Pinned cross-platform vectors matching klavidor-core safe_code_otp_test.dart
        assertEquals(Pair(2997, 5786), SafeCodeOtp.wordIndices(rfcKey, 1L, 7776))
        assertEquals(Pair(4413, 6530), SafeCodeOtp.wordIndices(rfcKey, 5666667L, 7776))
    }

    @Test
    fun alwaysProducesDistinctWordIndices() {
        for (c in 0L until 500L) {
            val (a, b) = SafeCodeOtp.wordIndices(rfcKey, c, 16)
            assertNotEquals("counter $c must produce distinct words", a, b)
        }
    }

    @Test
    fun rolloverGraceWindowLogicMatchesCore() {
        assertTrue(SafeCodeOtp.showPrevious(300, 300L))
        assertTrue(SafeCodeOtp.showPrevious(300, 344L))
        assertFalse(SafeCodeOtp.showPrevious(300, 345L))
        assertTrue(SafeCodeOtp.showPrevious(30, 59L))
    }

    @Test
    fun parsesEffWordlistLines() {
        val sample = "11111\tabacus\n11112\tabdomen\n\nbareword\n"
        assertEquals(listOf("abacus", "abdomen", "bareword"), SafeCodeOtp.parseEffWordlist(sample))
    }
}
