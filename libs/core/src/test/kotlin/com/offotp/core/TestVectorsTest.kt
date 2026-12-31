package com.offotp.core

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class TestVectorsTest {

    companion object {
        const val KEY_A1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
        const val MESSY_A1 = "O482 Oc2O aOrk 4csm 6mv3 eels 6Ork 4csm 6mv3 eels 6ldd jwh6"
        const val BAD_CHK_A1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH0"
        const val KEY_A2 = "06NB-QK6X-XRRK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-611J-7GCW"
        const val KEY_B1 = "0482-0C20-A2GV-5GYM-WQV0-E619-795N-RVBY-HY81-28HK-8JRT-7XZS"
        const val KEY_V2 = "0882-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-60PR-JKYE"

        private fun rfc6238Totp(secret: ByteArray, unixSec: Long, algo: String): String {
            val counterBe = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(unixSec / 30L).array()
            val mac = Mac.getInstance(algo)
            mac.init(SecretKeySpec(secret, algo))
            val h = mac.doFinal(counterBe)
            val off = h[h.size - 1].toInt() and 0x0F
            val bin = ((h[off].toInt() and 0x7F) shl 24) or
                ((h[off + 1].toInt() and 0xFF) shl 16) or
                ((h[off + 2].toInt() and 0xFF) shl 8) or
                (h[off + 3].toInt() and 0xFF)
            return (bin % 1_000_000).toString().padStart(6, '0')
        }
    }

    @Test
    fun `key fingerprints and identities match spec`() {
        val kA1 = KeyPayload.parse(KEY_A1)
        val kMessy = KeyPayload.parse(MESSY_A1)
        val kA2 = KeyPayload.parse(KEY_A2)
        val kB1 = KeyPayload.parse(KEY_B1)
        val kV2 = KeyPayload.parse(KEY_V2, allowAnyVersion = true)

        assertEquals("XAEH-T2WW", kA1.fingerprint)
        assertEquals("ea9d1d0b9c50a1e7c94af5f5e83a08a3", kA1.keyId)
        assertEquals(kA1.keyId, kMessy.keyId)
        assertEquals(kA1.fingerprint, kMessy.fingerprint)
        assertEquals(KEY_A1, kMessy.toEncodedString())

        assertEquals("A0KE-NJY4", kA2.fingerprint)
        assertEquals("BGTT-GB5T", kB1.fingerprint)
        assertEquals("WV8A-BJ6H", kV2.fingerprint)
    }

    @Test
    fun `all 13 deterministic positive test vectors match exact outputs and diverge from RFC 6238`() {
        data class Vector(
            val id: String,
            val keyStr: String,
            val allowAnyVersion: Boolean,
            val unixSec: Long,
            val expectedOtp: String,
            val rfcSha1: String,
            val rfcSha256: String
        )

        val vectors = listOf(
            Vector("TV-01", KEY_A1, false, 0L, "394840", "755224", "875740"),
            Vector("TV-02", KEY_A1, false, 29L, "394840", "755224", "875740"),
            Vector("TV-03", KEY_A1, false, 30L, "253887", "287082", "247374"),
            Vector("TV-04", KEY_A1, false, 59L, "253887", "287082", "247374"),
            Vector("TV-05", KEY_A1, false, 1797936240L, "007476", "780769", "861738"),
            Vector("TV-06", MESSY_A1, false, 1797936000L, "613498", "128434", "782002"),
            Vector("TV-07", KEY_A2, false, 1797936000L, "238810", "128434", "782002"),
            Vector("TV-08", KEY_B1, false, 1797936000L, "352631", "175714", "215233"),
            Vector("TV-09", KEY_A1, false, 2147483647L, "558074", "703886", "482412"),
            Vector("TV-10", KEY_A1, false, 4294967296L, "898945", "791428", "257617"),
            Vector("TV-11", KEY_V2, true, 1797936000L, "891024", "128434", "782002"),
            Vector("TV-12", KEY_A1, false, 1797935970L, "168379", "392601", "104424"),
            Vector("TV-13", KEY_A1, false, 1797936030L, "719924", "415197", "151953")
        )

        for (v in vectors) {
            KeyPayload.parse(v.keyStr, allowAnyVersion = v.allowAnyVersion).use { key ->
                val gen = OffOtpEngine.generate(key, v.unixSec)
                assertEquals(v.expectedOtp, gen.code, "Mismatch on ${v.id}")
                val sha1 = rfc6238Totp(key.masterSecretCopy(), v.unixSec, "HmacSHA1")
                val sha256 = rfc6238Totp(key.masterSecretCopy(), v.unixSec, "HmacSHA256")
                assertEquals(v.rfcSha1, sha1, "RFC SHA-1 sanity on ${v.id}")
                assertEquals(v.rfcSha256, sha256, "RFC SHA-256 sanity on ${v.id}")
                assertNotEquals(sha1, gen.code, "${v.id} must not equal RFC 6238 SHA-1")
                assertNotEquals(sha256, gen.code, "${v.id} must not equal RFC 6238 SHA-256")
            }
        }
    }

    @Test
    fun `all 4 negative test vectors are rejected without leaking raw secret`() {
        // NEG-01: Checksum tampered
        val e1 = assertThrows(OffOtpException::class.java) { KeyPayload.parse(BAD_CHK_A1) }
        assertEquals(OffOtpErrorCode.CHECKSUM_MISMATCH, e1.errorCode)
        assertFalse(e1.message!!.contains("JWH0"))

        // NEG-02: Forbidden Crockford char U
        val withU = "U" + KEY_A1.substring(1)
        val e2 = assertThrows(OffOtpException::class.java) { KeyPayload.parse(withU) }
        assertEquals(OffOtpErrorCode.INVALID_CHARACTER, e2.errorCode)

        // NEG-03: Unsupported version v2 rejected by v1 strict parser
        val e3 = assertThrows(OffOtpException::class.java) { KeyPayload.parse(KEY_V2) }
        assertEquals(OffOtpErrorCode.UNSUPPORTED_VERSION, e3.errorCode)

        // NEG-04: Negative timestamp and out-of-window OTP rejected
        KeyPayload.parse(KEY_A1).use { key ->
            val e4 = assertThrows(OffOtpException::class.java) { OffOtpEngine.generate(key, -1L) }
            assertEquals(OffOtpErrorCode.INVALID_TIMESTAMP, e4.errorCode)

            val codePlus60 = OffOtpEngine.generate(key, 1797936060L).code
            val verify = OffOtpEngine.verifyWindow(key, codePlus60, 1797936000L)
            assertFalse(verify.matched, "t+60 must be rejected outside +-1 window")

            // +-1 window codes must pass with exact offset
            assertEquals(-1, OffOtpEngine.verifyWindow(key, "168379", 1797936000L).offsetSteps)
            assertEquals(0, OffOtpEngine.verifyWindow(key, "613498", 1797936000L).offsetSteps)
            assertEquals(1, OffOtpEngine.verifyWindow(key, "719924", 1797936000L).offsetSteps)
        }
    }

    @Test
    fun `offline QR URI round-trip and strict validation`() {
        KeyPayload.parse(KEY_A1).use { key ->
            val uri = key.toOfflineQrUri("内网运维管理")
            assertTrue(uri.startsWith("offotp://v1?k="))
            val parsed = KeyPayload.parseInputOrUri(uri)
            assertEquals(key.keyId, parsed.payload.keyId)
            assertEquals("内网运维管理", parsed.suggestedLabel)
            parsed.payload.close()
        }

        // Standard otpauth://totp must be rejected
        val e = assertThrows(OffOtpException::class.java) {
            KeyPayload.parseInputOrUri("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP")
        }
        assertEquals(OffOtpErrorCode.INVALID_URI, e.errorCode)
    }
}
