package com.offotp.core

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class VerifierLedgerCryptoTest {

    @Test
    fun `simple json handles pretty multiline objects, escapes, unicode, and rejects malformed input`() {
        val pretty = """
            {
              "schema": "OFFOTP-PUBLIC-MANIFEST-V1",
              "exportedAtUtc": 1797936000,
              "entries": [
                {
                  "label": "内网\"运维\"\n测试\u0041",
                  "fingerprint": "XAEH-T2WW",
                  "key_id": "ea9d1d0b9c50a1e7c94af5f5e83a08a3",
                  "active": true,
                  "lastCounter": null
                }
              ]
            }
        """.trimIndent()

        val root = SimpleJson.parseObject(pretty)
        assertEquals("OFFOTP-PUBLIC-MANIFEST-V1", root["schema"])
        assertEquals(1797936000L, root["exportedAtUtc"])
        val entries = root["entries"] as List<*>
        assertEquals(1, entries.size)
        val first = entries[0] as Map<*, *>
        assertEquals("内网\"运维\"\n测试A", first["label"])
        assertEquals(true, first["active"])
        assertNull(first["lastCounter"])

        // Round-trip stringify -> parse
        val roundTrip = SimpleJson.parseObject(SimpleJson.stringify(root, indent = 2))
        assertEquals(root, roundTrip)

        // Reject trailing junk and unclosed objects
        assertThrows(IllegalArgumentException::class.java) { SimpleJson.parseObject("{}\"extra\"") }
        assertThrows(IllegalArgumentException::class.java) { SimpleJson.parseObject("{\"a\":1") }
    }

    @Test
    fun `verifier ledger crypto round-trip, wrong passphrase, and aad tamper detection`() {
        val ledger = linkedMapOf<String, Any?>(
            "schema" to VerifierLedgerCrypto.LEDGER_SCHEMA,
            "maxSeenUtcSec" to 1797936000L,
            "entries" to listOf(
                linkedMapOf<String, Any?>(
                    "keyId" to "ea9d1d0b9c50a1e7c94af5f5e83a08a3",
                    "fingerprint" to "XAEH-T2WW",
                    "encodedKey" to TestVectorsTest.KEY_A1,
                    "status" to "ACTIVE",
                    "lastAcceptedCounter" to 59931200L
                )
            )
        )

        val encJson = VerifierLedgerCrypto.encryptLedgerJson(ledger, "BackupPass#2026".toCharArray(), iterations = 100_000)
        assertFalse(encJson.contains("0482-0C20"), "Encrypted envelope must not contain plaintext key")

        val dec = VerifierLedgerCrypto.decryptLedgerJson(encJson, "BackupPass#2026".toCharArray())
        assertEquals(1797936000L, (dec["maxSeenUtcSec"] as Number).toLong())
        val entries = dec["entries"] as List<*>
        assertEquals(1, entries.size)

        // Wrong passphrase -> VAULT_DECRYPT_FAILED
        val err1 = assertThrows(OffOtpException::class.java) {
            VerifierLedgerCrypto.decryptLedgerJson(encJson, "WrongPass#2026".toCharArray())
        }
        assertEquals(OffOtpErrorCode.VAULT_DECRYPT_FAILED, err1.errorCode)

        // Tampered iterations (AAD mismatch) -> VAULT_DECRYPT_FAILED
        val tampered = encJson.replace("100000", "100001")
        val err2 = assertThrows(OffOtpException::class.java) {
            VerifierLedgerCrypto.decryptLedgerJson(tampered, "BackupPass#2026".toCharArray())
        }
        assertEquals(OffOtpErrorCode.VAULT_DECRYPT_FAILED, err2.errorCode)
    }
}
