package com.offotp.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * OFFOTP-V1 核心动态口令计算与常量时间窗口验证引擎。
 *
 * 密码学流水线：
 * 1. HKDF-SHA256(salt=HKDF_SALT, ikm=master_secret, info=HKDF_PREFIX||version||issuer_tag, L=32) -> subkey
 * 2. counter = floor(utcUnixSec / 30), counter_be = uint64_be(counter)
 * 3. mac = HMAC-SHA256(subkey, MAC_PREFIX || version || issuer_tag || counter_be)
 * 4. digest = SHA-256(MIX_PREFIX || mac || counter_be)
 * 5. offset = digest[31] & 0x0F -> 31-bit dynamic truncation
 * 6. otp = format("%06d", binary % 1_000_000)
 */
object OffOtpEngine {

    data class GeneratedCode(
        val code: String,
        val counter: Long,
        val remainingSeconds: Int,
        val periodStartUtc: Long,
        val periodEndUtc: Long
    )

    data class WindowMatch(
        val matched: Boolean,
        val matchedCounter: Long?,
        val offsetSteps: Int? // -1, 0, or +1
    )

    fun generate(key: KeyPayload, utcUnixSec: Long): GeneratedCode {
        if (utcUnixSec < 0) {
            throw OffOtpException(OffOtpErrorCode.INVALID_TIMESTAMP)
        }
        val counter = utcUnixSec / OffOtpSpec.STEP_SECONDS
        val code = generateForCounter(
            version = key.version,
            issuerTag = key.borrowIssuerTag(),
            masterSecret = key.borrowMasterSecret(),
            counter = counter
        )
        val elapsed = (utcUnixSec % OffOtpSpec.STEP_SECONDS).toInt()
        val remaining = (OffOtpSpec.STEP_SECONDS - elapsed).toInt()
        val start = counter * OffOtpSpec.STEP_SECONDS
        return GeneratedCode(
            code = code,
            counter = counter,
            remainingSeconds = remaining,
            periodStartUtc = start,
            periodEndUtc = start + OffOtpSpec.STEP_SECONDS
        )
    }

    fun generateForCounter(
        version: Byte,
        issuerTag: ByteArray,
        masterSecret: ByteArray,
        counter: Long
    ): String {
        if (counter < 0) {
            throw OffOtpException(OffOtpErrorCode.INVALID_TIMESTAMP)
        }
        val subkey = deriveSubkey(version, issuerTag, masterSecret)
        val counterBe = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(counter).array()
        var macOut: ByteArray? = null
        var digest: ByteArray? = null
        try {
            val macMsg = CryptoUtils.concat(
                OffOtpSpec.MAC_PREFIX,
                byteArrayOf(version),
                issuerTag,
                counterBe
            )
            macOut = hmacSha256(subkey, macMsg)
            val md = MessageDigest.getInstance("SHA-256")
            md.update(OffOtpSpec.MIX_PREFIX)
            md.update(macOut)
            md.update(counterBe)
            digest = md.digest()

            val offset = digest[31].toInt() and 0x0F
            val binary = ((digest[offset].toInt() and 0x7F) shl 24) or
                ((digest[offset + 1].toInt() and 0xFF) shl 16) or
                ((digest[offset + 2].toInt() and 0xFF) shl 8) or
                (digest[offset + 3].toInt() and 0xFF)

            val num = binary % OffOtpSpec.MODULUS
            return num.toString().padStart(OffOtpSpec.DIGITS, '0')
        } finally {
            CryptoUtils.wipe(subkey, macOut, digest)
        }
    }

    /**
     * 常量时间比较：评估当前时间片及前后 ±1 个时间片（总计评估全部候选，不提前短路返回）。
     */
    fun verifyWindow(key: KeyPayload, candidateCode: String, utcUnixSec: Long): WindowMatch {
        if (utcUnixSec < 0) {
            throw OffOtpException(OffOtpErrorCode.INVALID_TIMESTAMP)
        }
        val cleaned = candidateCode.trim().replace(" ", "")
        if (cleaned.length != OffOtpSpec.DIGITS || !cleaned.all { it in '0'..'9' }) {
            throw OffOtpException(OffOtpErrorCode.INVALID_OTP_FORMAT)
        }
        val currentCounter = utcUnixSec / OffOtpSpec.STEP_SECONDS
        val offsets = intArrayOf(-1, 0, 1)

        var anyMatch = false
        var hitCounter = -1L
        var hitOffset = 0

        for (delta in offsets) {
            val targetCounter = currentCounter + delta
            if (targetCounter < 0) continue
            val expected = generateForCounter(
                version = key.version,
                issuerTag = key.borrowIssuerTag(),
                masterSecret = key.borrowMasterSecret(),
                counter = targetCounter
            )
            val eq = CryptoUtils.constantTimeEqualsAscii(expected, cleaned)
            if (eq && !anyMatch) {
                anyMatch = true
                hitCounter = targetCounter
                hitOffset = delta
            }
        }

        return if (anyMatch) {
            WindowMatch(matched = true, matchedCounter = hitCounter, offsetSteps = hitOffset)
        } else {
            WindowMatch(matched = false, matchedCounter = null, offsetSteps = null)
        }
    }

    internal fun deriveSubkey(version: Byte, issuerTag: ByteArray, masterSecret: ByteArray): ByteArray {
        val prk = hmacSha256(OffOtpSpec.HKDF_SALT, masterSecret)
        try {
            val info = CryptoUtils.concat(
                OffOtpSpec.HKDF_PREFIX,
                byteArrayOf(version),
                issuerTag,
                byteArrayOf(0x01)
            )
            return hmacSha256(prk, info)
        } finally {
            CryptoUtils.wipe(prk)
        }
    }

    fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(msg)
    }
}
