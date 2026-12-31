package com.offotp.core

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

class VaultCryptoTest {

    private val fastTestProfile = VaultCrypto.KdfProfile(memoryKiB = 4096, iterations = 1, parallelism = 1)

    @Test
    fun `encrypt and decrypt round-trip succeeds and wrong passphrase fails`() {
        val secretJson = """{"entries":[{"label":"测试","key":"${TestVectorsTest.KEY_A1}"}]}"""
            .toByteArray(StandardCharsets.UTF_8)

        val encrypted = VaultCrypto.encrypt(secretJson, "StrongPass#2026".toCharArray(), fastTestProfile)
        // Ciphertext must not contain plaintext key
        assertFalse(String(encrypted, StandardCharsets.ISO_8859_1).contains("0482-0C20"))

        val decrypted = VaultCrypto.decrypt(encrypted, "StrongPass#2026".toCharArray())
        assertArrayEquals(secretJson, decrypted)

        // Wrong passphrase must fail
        val err = assertThrows(OffOtpException::class.java) {
            VaultCrypto.decrypt(encrypted, "WrongPass#2026".toCharArray())
        }
        assertEquals(OffOtpErrorCode.VAULT_DECRYPT_FAILED, err.errorCode)

        // Tampered header AAD must fail
        val tampered = encrypted.copyOf()
        tampered[20] = (tampered[20].toInt() xor 0x01).toByte()
        val err2 = assertThrows(OffOtpException::class.java) {
            VaultCrypto.decrypt(tampered, "StrongPass#2026".toCharArray())
        }
        assertEquals(OffOtpErrorCode.VAULT_DECRYPT_FAILED, err2.errorCode)
    }
}
