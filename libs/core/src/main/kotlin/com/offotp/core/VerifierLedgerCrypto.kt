package com.offotp.core

import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * 验证方双端互通（verifier-cli ↔ verifier-web）加密账本信封。
 *
 * 与 verifier-web/ledger-store.js 100% 比特级兼容：
 * - schema: "OFFOTP-WEB-LEDGER-ENC-V1"
 * - kdf: "PBKDF2-SHA256"（默认 210,000 轮，兼容 WebCrypto 原生支持）
 * - cipher: AES-256-GCM（12B IV, 128-bit Tag）
 * - AAD: UTF-8("OFFOTP-WEB-LEDGER-V1|<iterations>|<saltB64>|<ivB64>")
 */
object VerifierLedgerCrypto {
    const val ENVELOPE_SCHEMA = "OFFOTP-WEB-LEDGER-ENC-V1"
    const val LEDGER_SCHEMA = "OFFOTP-VERIFIER-LEDGER-V1"
    const val KDF_NAME = "PBKDF2-SHA256"
    const val DEFAULT_ITERATIONS = 210_000
    const val MIN_ITERATIONS = 100_000
    const val MAX_ITERATIONS = 2_000_000
    private const val SALT_LEN = 16
    private const val IV_LEN = 12
    private const val KEY_BITS = 256
    private const val GCM_TAG_BITS = 128

    private val secureRandom = SecureRandom()

    fun encryptLedgerJson(
        ledgerObject: Map<String, Any?>,
        passphrase: CharArray,
        iterations: Int = DEFAULT_ITERATIONS
    ): String {
        require(passphrase.size >= 6) { "导出加密备份密码至少需要 6 位字符" }
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) { "PBKDF2 迭代轮数超出安全允许范围" }

        val salt = ByteArray(SALT_LEN).also { secureRandom.nextBytes(it) }
        val iv = ByteArray(IV_LEN).also { secureRandom.nextBytes(it) }
        val saltB64 = Base64.getEncoder().encodeToString(salt)
        val ivB64 = Base64.getEncoder().encodeToString(iv)
        val aad = "OFFOTP-WEB-LEDGER-V1|$iterations|$saltB64|$ivB64".toByteArray(StandardCharsets.UTF_8)

        val plainBytes = SimpleJson.stringify(ledgerObject).toByteArray(StandardCharsets.UTF_8)
        val aesKey = derivePbkdf2Key(passphrase, salt, iterations)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            val ct = cipher.doFinal(plainBytes)
            val envelope = linkedMapOf<String, Any?>(
                "schema" to ENVELOPE_SCHEMA,
                "kdf" to KDF_NAME,
                "iterations" to iterations,
                "salt" to saltB64,
                "iv" to ivB64,
                "ciphertext" to Base64.getEncoder().encodeToString(ct)
            )
            return SimpleJson.stringify(envelope, indent = 2) + "\n"
        } finally {
            CryptoUtils.wipe(plainBytes, aesKey)
        }
    }

    fun decryptLedgerJson(envelopeJson: String, passphrase: CharArray): Map<String, Any?> {
        val env = try {
            SimpleJson.parseObject(envelopeJson)
        } catch (_: Exception) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val schema = env["schema"] as? String
        val kdf = env["kdf"] as? String
        if (schema != ENVELOPE_SCHEMA || (kdf != null && kdf != KDF_NAME)) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val iterations = (env["iterations"] as? Number)?.toInt() ?: DEFAULT_ITERATIONS
        if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val saltB64 = env["salt"] as? String ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        val ivB64 = env["iv"] as? String ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        val ctB64 = env["ciphertext"] as? String ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)

        val salt: ByteArray
        val iv: ByteArray
        val ct: ByteArray
        try {
            salt = Base64.getDecoder().decode(saltB64)
            iv = Base64.getDecoder().decode(ivB64)
            ct = Base64.getDecoder().decode(ctB64)
        } catch (_: Exception) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        if (salt.size != SALT_LEN || iv.size != IV_LEN || ct.size < 16) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }

        val aad = "OFFOTP-WEB-LEDGER-V1|$iterations|$saltB64|$ivB64".toByteArray(StandardCharsets.UTF_8)
        val aesKey = derivePbkdf2Key(passphrase, salt, iterations)
        var plainBytes: ByteArray? = null
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            plainBytes = cipher.doFinal(ct)
            val parsed = SimpleJson.parseObject(String(plainBytes, StandardCharsets.UTF_8))
            if (parsed["schema"] != LEDGER_SCHEMA) {
                throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
            }
            return parsed
        } catch (e: OffOtpException) {
            throw e
        } catch (_: Exception) {
            throw OffOtpException(OffOtpErrorCode.VAULT_DECRYPT_FAILED)
        } finally {
            CryptoUtils.wipe(aesKey, plainBytes)
        }
    }

    private fun derivePbkdf2Key(passphrase: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passphrase, salt, iterations, KEY_BITS)
        try {
            val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            return skf.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
