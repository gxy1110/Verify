package com.offotp.core

import java.nio.charset.StandardCharsets

/**
 * OFFOTP-V1 协议常量与错误码定义（零网络依赖）。
 * 所有错误类型均不包含原始密钥或动态口令明文，防止日志泄露。
 */
object OffOtpSpec {
    const val PROTOCOL_VERSION_V1: Byte = 0x01
    const val STEP_SECONDS: Long = 30L
    const val DIGITS: Int = 6
    const val MODULUS: Int = 1_000_000

    const val VERSION_BYTES: Int = 1
    const val ISSUER_TAG_BYTES: Int = 5
    const val MASTER_SECRET_BYTES: Int = 20
    const val CHECKSUM_BYTES: Int = 4
    const val BODY_BYTES: Int = VERSION_BYTES + ISSUER_TAG_BYTES + MASTER_SECRET_BYTES // 26
    const val PAYLOAD_BYTES: Int = BODY_BYTES + CHECKSUM_BYTES // 30 bytes = 240 bits = 48 Base32 chars
    const val ENCODED_KEY_LENGTH: Int = 48

    const val URI_SCHEME: String = "offotp"
    const val URI_SCHEME_KOTP: String = "kotp"
    const val URI_HOST_V1: String = "v1"
    const val MAX_LABEL_LENGTH: Int = 64

    val KEY_CHK_PREFIX: ByteArray = "OFFOTP-KEY-CHK|".toByteArray(StandardCharsets.US_ASCII)
    val KEY_FP_PREFIX: ByteArray = "OFFOTP-KEY-FP|".toByteArray(StandardCharsets.US_ASCII)
    val HKDF_SALT: ByteArray = "OFFOTP-V1-HKDF-SALT-2026".toByteArray(StandardCharsets.US_ASCII)
    val HKDF_PREFIX: ByteArray = "OFFOTP-V1-SUBKEY|".toByteArray(StandardCharsets.US_ASCII)
    val MAC_PREFIX: ByteArray = "OFFOTP-V1-MAC|".toByteArray(StandardCharsets.US_ASCII)
    val MIX_PREFIX: ByteArray = "OFFOTP-V1-MIX|".toByteArray(StandardCharsets.US_ASCII)

    /** 2026-01-01 00:00:00 UTC，作为验证方离线时钟合理下界 */
    const val MIN_VALID_VERIFIER_UTC_SEC: Long = 1767225600L
}

enum class OffOtpErrorCode(val code: String, val userMessage: String) {
    INVALID_CHARACTER("E_FMT_CHAR", "密钥包含非法字符（例如禁用字母 U 或非 ASCII 符号）"),
    INVALID_LENGTH("E_FMT_LEN", "密钥长度不正确，归一化后必须为 48 位 Crockford Base32 字符"),
    CHECKSUM_MISMATCH("E_CHK_FAIL", "密钥校验码不匹配，请检查是否抄录有误"),
    UNSUPPORTED_VERSION("E_VER_UNSUP", "不支持的密钥协议版本，当前客户端仅支持 V1"),
    INVALID_URI("E_URI_FMT", "离线二维码格式无效，仅支持 offotp://v1 或 kotp://v1 规范载荷"),
    INVALID_TIMESTAMP("E_TIME_NEG", "UTC 时间戳非法（不得为负数）"),
    INVALID_OTP_FORMAT("E_OTP_FMT", "动态口令必须为 6 位数字"),
    DUPLICATE_KEY("E_KEY_DUP", "该密钥已存在，拒绝重复导入"),
    VAULT_DECRYPT_FAILED("E_VAULT_DEC", "金库解密失败：口令错误或文件已损坏/被篡改"),
    VAULT_FORMAT_INVALID("E_VAULT_FMT", "金库文件格式无效或版本不受支持")
}

class OffOtpException(val errorCode: OffOtpErrorCode) : IllegalArgumentException(
    "${errorCode.code}: ${errorCode.userMessage}"
)
