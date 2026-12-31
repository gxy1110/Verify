package com.offotp.core

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 加密金库容器（用于本地安全持久化与加密备份导出）。
 *
 * 二进制格式：
 * - Magic: 8B ("OFFVLT01")
 * - Version: 1B (0x01)
 * - KDF Memory KiB: 4B BE (默认 65536 = 64 MiB)
 * - KDF Iterations: 4B BE (默认 3)
 * - KDF Parallelism: 1B (默认 1)
 * - Salt: 16B random
 * - Nonce: 12B random
 * - Ciphertext + 16B GCM AuthTag (AAD = 前 46 字节头信息，防参数篡改)
 */
object VaultCrypto {
    private val MAGIC = "OFFVLT01".toByteArray(StandardCharsets.US_ASCII)
    private const val FORMAT_VERSION: Byte = 0x01
    private const val SALT_LEN = 16
    private const val NONCE_LEN = 12
    private const val KEY_LEN = 32
    private const val GCM_TAG_BITS = 128
    private const val HEADER_LEN = 8 + 1 + 4 + 4 + 1 + SALT_LEN + NONCE_LEN // 46 bytes

    private val secureRandom = SecureRandom()

    data class KdfProfile(
        val memoryKiB: Int = 65536, // 64 MiB
        val iterations: Int = 3,
        val parallelism: Int = 1
    )

    val DEFAULT_PROFILE = KdfProfile(memoryKiB = 65536, iterations = 3, parallelism = 1)
    val MOBILE_BALANCED_PROFILE = KdfProfile(memoryKiB = 32768, iterations = 3, parallelism = 1)

    fun encrypt(
        plaintext: ByteArray,
        passphrase: CharArray,
        profile: KdfProfile = DEFAULT_PROFILE
    ): ByteArray {
        val salt = ByteArray(SALT_LEN).also { secureRandom.nextBytes(it) }
        val nonce = ByteArray(NONCE_LEN).also { secureRandom.nextBytes(it) }
        val header = ByteBuffer.allocate(HEADER_LEN).order(ByteOrder.BIG_ENDIAN).apply {
            put(MAGIC)
            put(FORMAT_VERSION)
            putInt(profile.memoryKiB)
            putInt(profile.iterations)
            put(profile.parallelism.toByte())
            put(salt)
            put(nonce)
        }.array()

        val key = deriveArgon2idKey(passphrase, salt, profile)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
            cipher.updateAAD(header)
            val ct = cipher.doFinal(plaintext)
            return CryptoUtils.concat(header, ct)
        } finally {
            CryptoUtils.wipe(key)
        }
    }

    fun decrypt(container: ByteArray, passphrase: CharArray): ByteArray {
        if (container.size < HEADER_LEN + 16) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val magic = container.copyOfRange(0, 8)
        if (!CryptoUtils.constantTimeEquals(magic, MAGIC)) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val buf = ByteBuffer.wrap(container, 8, HEADER_LEN - 8).order(ByteOrder.BIG_ENDIAN)
        val version = buf.get()
        if (version != FORMAT_VERSION) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val memKiB = buf.int
        val iterations = buf.int
        val parallelism = buf.get().toInt() and 0xFF
        if (memKiB < 1024 || memKiB > 524288 || iterations < 1 || iterations > 20 || parallelism < 1 || parallelism > 8) {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val salt = ByteArray(SALT_LEN).also { buf.get(it) }
        val nonce = ByteArray(NONCE_LEN).also { buf.get(it) }
        val header = container.copyOfRange(0, HEADER_LEN)
        val ciphertext = container.copyOfRange(HEADER_LEN, container.size)

        val key = deriveArgon2idKey(passphrase, salt, KdfProfile(memKiB, iterations, parallelism))
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
            cipher.updateAAD(header)
            return cipher.doFinal(ciphertext)
        } catch (_: Exception) {
            throw OffOtpException(OffOtpErrorCode.VAULT_DECRYPT_FAILED)
        } finally {
            CryptoUtils.wipe(key)
        }
    }

    private fun deriveArgon2idKey(passphrase: CharArray, salt: ByteArray, profile: KdfProfile): ByteArray {
        val passBytes = String(passphrase).toByteArray(StandardCharsets.UTF_8)
        try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(profile.memoryKiB)
                .withIterations(profile.iterations)
                .withParallelism(profile.parallelism)
                .build()
            val gen = Argon2BytesGenerator()
            gen.init(params)
            val out = ByteArray(KEY_LEN)
            gen.generateBytes(passBytes, out)
            return out
        } finally {
            CryptoUtils.wipe(passBytes)
        }
    }
}
