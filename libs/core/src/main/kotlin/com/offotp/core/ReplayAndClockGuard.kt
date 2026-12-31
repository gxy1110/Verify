package com.offotp.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * 验证方离线时钟异常守卫与严格单调防重放决策逻辑。
 */
object ReplayAndClockGuard {

    enum class ClockStatus {
        OK,
        WARN_POSSIBLE_DRIFT_AHEAD,   // 连续命中 -1，验证方时钟可能偏快
        WARN_POSSIBLE_DRIFT_BEHIND,  // 连续命中 +1，验证方时钟可能偏慢
        ERR_CLOCK_ROLLBACK,          // 当前 UTC 倒退或早于协议下界
        ERR_CLOCK_FORWARD_JUMP       // 与单调时钟对比发生异常前跳
    }

    data class ClockAssessment(
        val status: ClockStatus,
        val blocking: Boolean,
        val message: String
    )

    /**
     * 评估验证方本机 UTC 时钟健康状态，绝不静默放宽窗口。
     */
    fun assessVerifierClock(
        currentUtcSec: Long,
        maxSeenUtcSec: Long?,
        lastCheckUtcSec: Long? = null,
        lastCheckMonoSec: Long? = null,
        currentMonoSec: Long? = null,
        recentOffsets: List<Int> = emptyList(),
        minValidUtcSec: Long = OffOtpSpec.MIN_VALID_VERIFIER_UTC_SEC,
        maxAllowedRollbackSec: Long = 2L,
        maxAllowedForwardJumpSec: Long = 300L,
        driftStreakThreshold: Int = 5
    ): ClockAssessment {
        if (currentUtcSec < minValidUtcSec) {
            return ClockAssessment(
                status = ClockStatus.ERR_CLOCK_ROLLBACK,
                blocking = true,
                message = "验证方 UTC 时间异常偏早（$currentUtcSec < 协议下界 $minValidUtcSec），拒绝验证，请立即核对系统时钟与 BIOS RTC。"
            )
        }
        if (maxSeenUtcSec != null && currentUtcSec < maxSeenUtcSec - maxAllowedRollbackSec) {
            val delta = maxSeenUtcSec - currentUtcSec
            return ClockAssessment(
                status = ClockStatus.ERR_CLOCK_ROLLBACK,
                blocking = true,
                message = "检测到验证方时钟回拨 ${delta} 秒（当前 $currentUtcSec < 历史最高 $maxSeenUtcSec），已阻断验证并拒绝放宽窗口。"
            )
        }
        if (lastCheckUtcSec != null && lastCheckMonoSec != null && currentMonoSec != null && currentMonoSec >= lastCheckMonoSec) {
            val wallDelta = currentUtcSec - lastCheckUtcSec
            val monoDelta = currentMonoSec - lastCheckMonoSec
            if (wallDelta - monoDelta > maxAllowedForwardJumpSec) {
                return ClockAssessment(
                    status = ClockStatus.ERR_CLOCK_FORWARD_JUMP,
                    blocking = true,
                    message = "检测到验证方时钟异常前跳 ${wallDelta - monoDelta} 秒，已暂停验证，请人工确认权威 UTC 时间后重置时钟锚点。"
                )
            }
        }
        if (recentOffsets.size >= driftStreakThreshold) {
            val tail = recentOffsets.takeLast(driftStreakThreshold)
            if (tail.all { it == 1 }) {
                return ClockAssessment(
                    status = ClockStatus.WARN_POSSIBLE_DRIFT_BEHIND,
                    blocking = false,
                    message = "警告：最近 $driftStreakThreshold 次验证全部落在 +1 时间片，验证方本机时钟疑似偏慢 15~30 秒，请尽快与离线权威时间源核对。"
                )
            }
            if (tail.all { it == -1 }) {
                return ClockAssessment(
                    status = ClockStatus.WARN_POSSIBLE_DRIFT_AHEAD,
                    blocking = false,
                    message = "警告：最近 $driftStreakThreshold 次验证全部落在 -1 时间片，验证方本机时钟疑似偏快 15~30 秒，请尽快与离线权威时间源核对。"
                )
            }
        }
        return ClockAssessment(
            status = ClockStatus.OK,
            blocking = false,
            message = "验证方离线时钟检查正常。"
        )
    }

    /**
     * 严格单调时间片推进防重放判定：仅接受严格大于已消费最高时间片的动态码。
     */
    fun isReplay(lastAcceptedCounter: Long?, matchedCounter: Long): Boolean {
        if (lastAcceptedCounter == null) return false
        return matchedCounter <= lastAcceptedCounter
    }

    /**
     * 计算已使用动态码的本地加盐不可逆摘要（供审计存证，绝不落盘明文 6 位码）。
     */
    fun computeConsumedOtpDigest(localPepper: ByteArray, keyId: String, counter: Long, otpCode: String): String {
        val cbe = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(counter).array()
        val msg = CryptoUtils.concat(
            "OFFOTP-REPLAY-DIGEST|".toByteArray(StandardCharsets.US_ASCII),
            keyId.toByteArray(StandardCharsets.US_ASCII),
            cbe,
            otpCode.toByteArray(StandardCharsets.US_ASCII)
        )
        return CryptoUtils.toHex(OffOtpEngine.hmacSha256(localPepper, msg))
    }
}
