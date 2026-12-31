package com.offotp.core

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64

class StandardOtpTest {

    @Test
    fun `RFC 4226 HOTP official test vectors match exactly`() {
        // RFC 4226 Appendix D secret = "12345678901234567890"
        val secret = "12345678901234567890".toByteArray(StandardCharsets.US_ASCII)
        val expected = listOf(
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489"
        )
        for (c in expected.indices) {
            assertEquals(expected[c], StandardOtpEngine.generateHotp(secret, c.toLong(), StandardOtpAlgorithm.SHA1, 6))
        }
    }

    @Test
    fun `RFC 6238 TOTP official 8-digit SHA1, SHA256, SHA512 test vectors match exactly`() {
        val sSha1 = Rfc4648Base32.encode("12345678901234567890".toByteArray(StandardCharsets.US_ASCII))
        val sSha256 = Rfc4648Base32.encode("12345678901234567890123456789012".toByteArray(StandardCharsets.US_ASCII))
        val sSha512 = Rfc4648Base32.encode(
            "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(StandardCharsets.US_ASCII)
        )

        assertEquals(
            "94287082",
            StandardOtpEngine.generateTotp(
                StandardOtpAccount(StandardOtpType.TOTP, sSha1, algorithm = StandardOtpAlgorithm.SHA1, digits = 8),
                59L
            ).code
        )
        assertEquals(
            "46119246",
            StandardOtpEngine.generateTotp(
                StandardOtpAccount(StandardOtpType.TOTP, sSha256, algorithm = StandardOtpAlgorithm.SHA256, digits = 8),
                59L
            ).code
        )
        assertEquals(
            "90693936",
            StandardOtpEngine.generateTotp(
                StandardOtpAccount(StandardOtpType.TOTP, sSha512, algorithm = StandardOtpAlgorithm.SHA512, digits = 8),
                59L
            ).code
        )
    }

    @Test
    fun `otpauth URI parsing and kotp URI alias compatibility`() {
        val totp = StandardOtpEngine.parseOtpAuthUri(
            "otpauth://totp/GitHub:alice%40example.com?secret=JBSW-Y3DP-EHPK-3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30"
        )
        assertEquals(StandardOtpType.TOTP, totp.type)
        assertEquals("GitHub", totp.issuer)
        assertEquals("alice@example.com", totp.accountName)
        assertEquals(StandardOtpAlgorithm.SHA256, totp.algorithm)
        assertEquals("JBSWY3DPEHPK3PXP", totp.normalizedSecret)

        val hotp = StandardOtpEngine.parseOtpAuthUri(
            "otpauth://hotp/Corp:ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=5"
        )
        assertEquals(StandardOtpType.HOTP, hotp.type)
        assertEquals(5L, hotp.counter)
        assertEquals("254676", StandardOtpEngine.generateHotp(hotp))

        // KOTP kotp://v1 alias must parse identically to offotp://v1
        val kotpParsed = KeyPayload.parseInputOrUri("kotp://v1?k=${TestVectorsTest.KEY_A1}&label=KOTP%20测试")
        assertEquals("XAEH-T2WW", kotpParsed.payload.fingerprint)
        assertEquals("KOTP 测试", kotpParsed.suggestedLabel)
        kotpParsed.payload.close()
    }

    @Test
    fun `google authenticator otpauth-migration protobuf batch decoding`() {
        // 手工构造符合 Google Authenticator MigrationPayload Protobuf 规范的 2 条账号
        fun writeVarint(out: ByteArrayOutputStream, v: Long) {
            var x = v
            while (true) {
                if ((x and 0x7FL.inv()) == 0L) {
                    out.write(x.toInt())
                    return
                }
                out.write(((x and 0x7F) or 0x80).toInt())
                x = x ushr 7
            }
        }
        fun writeBytes(out: ByteArrayOutputStream, field: Int, data: ByteArray) {
            writeVarint(out, ((field shl 3) or 2).toLong())
            writeVarint(out, data.size.toLong())
            out.write(data)
        }
        fun writeIntField(out: ByteArrayOutputStream, field: Int, value: Long) {
            writeVarint(out, ((field shl 3) or 0).toLong())
            writeVarint(out, value)
        }

        val entry1 = ByteArrayOutputStream().apply {
            writeBytes(this, 1, "12345678901234567890".toByteArray(StandardCharsets.US_ASCII))
            writeBytes(this, 2, "alice@google.com".toByteArray(StandardCharsets.UTF_8))
            writeBytes(this, 3, "Google".toByteArray(StandardCharsets.UTF_8))
            writeIntField(this, 4, 1) // SHA1
            writeIntField(this, 5, 1) // SIX
            writeIntField(this, 6, 2) // TOTP
        }.toByteArray()

        val entry2 = ByteArrayOutputStream().apply {
            writeBytes(this, 1, "12345678901234567890".toByteArray(StandardCharsets.US_ASCII))
            writeBytes(this, 2, "Corp:admin".toByteArray(StandardCharsets.UTF_8))
            writeIntField(this, 4, 2) // SHA256
            writeIntField(this, 5, 2) // EIGHT
            writeIntField(this, 6, 1) // HOTP
            writeIntField(this, 7, 3) // counter = 3
        }.toByteArray()

        val payload = ByteArrayOutputStream().apply {
            writeBytes(this, 1, entry1)
            writeBytes(this, 1, entry2)
            writeIntField(this, 2, 1) // version = 1
        }.toByteArray()

        val b64 = Base64.getEncoder().encodeToString(payload)
        val uri = "otpauth-migration://offline?data=${java.net.URLEncoder.encode(b64, "UTF-8")}"
        val accounts = StandardOtpEngine.parseMigrationUri(uri)

        assertEquals(2, accounts.size)
        assertEquals(StandardOtpType.TOTP, accounts[0].type)
        assertEquals("Google", accounts[0].issuer)
        assertEquals("alice@google.com", accounts[0].accountName)
        assertEquals(6, accounts[0].digits)
        assertEquals("287082", StandardOtpEngine.generateTotp(accounts[0], 59L).code)

        assertEquals(StandardOtpType.HOTP, accounts[1].type)
        assertEquals("Corp", accounts[1].issuer)
        assertEquals("admin", accounts[1].accountName)
        assertEquals(StandardOtpAlgorithm.SHA256, accounts[1].algorithm)
        assertEquals(8, accounts[1].digits)
        assertEquals(3L, accounts[1].counter)
    }
}
