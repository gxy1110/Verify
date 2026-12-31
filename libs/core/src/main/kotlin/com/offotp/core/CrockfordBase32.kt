package com.offotp.core

/**
 * Crockford Base32 严格编解码器（仅处理 5 字节倍数载荷，零填充位歧义）。
 * 字母表: 0123456789ABCDEFGHJKMNPQRSTVWXYZ (排除 I, L, O, U)
 */
object CrockfordBase32 {
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) {
            this[ALPHABET[i].code] = i
        }
    }

    /**
     * 将 5 字节整倍数的字节串编码为每 4 字符以 '-' 分组的 Crockford Base32。
     */
    fun encodeGrouped(data: ByteArray): String {
        require(data.size % 5 == 0) { "Payload byte length must be divisible by 5 for zero-padding Base32" }
        val totalChars = (data.size * 8) / 5
        val sb = StringBuilder(totalChars + (totalChars / 4))
        var buffer = 0
        var bitsLeft = 0
        var charCount = 0

        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                bitsLeft -= 5
                val idx = (buffer ushr bitsLeft) and 0x1F
                if (charCount > 0 && charCount % 4 == 0) {
                    sb.append('-')
                }
                sb.append(ALPHABET[idx])
                charCount++
            }
        }
        return sb.toString()
    }

    /**
     * 归一化用户输入：去除空白、'-'、'_'，转大写，映射 O->0、I/L->1，拒绝 U 及任何非法字符。
     */
    fun normalize(input: String, expectedLength: Int = OffOtpSpec.ENCODED_KEY_LENGTH): String {
        val sb = StringBuilder(expectedLength)
        for (ch in input) {
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-' || ch == '_') {
                continue
            }
            val code = ch.code
            if (code >= 128) {
                throw OffOtpException(OffOtpErrorCode.INVALID_CHARACTER)
            }
            val upper = if (ch in 'a'..'z') (code - 32).toChar() else ch
            val mapped = when (upper) {
                'O' -> '0'
                'I', 'L' -> '1'
                else -> upper
            }
            if (DECODE_TABLE[mapped.code] < 0) {
                throw OffOtpException(OffOtpErrorCode.INVALID_CHARACTER)
            }
            sb.append(mapped)
        }
        if (sb.length != expectedLength) {
            throw OffOtpException(OffOtpErrorCode.INVALID_LENGTH)
        }
        return sb.toString()
    }

    /**
     * 归一化并严格解码为精确字节长度（零尾位填充）。
     */
    fun decodeStrict(input: String, expectedByteLength: Int = OffOtpSpec.PAYLOAD_BYTES): ByteArray {
        require(expectedByteLength % 5 == 0)
        val expectedChars = (expectedByteLength * 8) / 5
        val normalized = normalize(input, expectedChars)
        val out = ByteArray(expectedByteLength)
        var buffer = 0
        var bitsLeft = 0
        var outPos = 0

        for (ch in normalized) {
            val val5 = DECODE_TABLE[ch.code]
            buffer = (buffer shl 5) or val5
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                out[outPos++] = ((buffer ushr bitsLeft) and 0xFF).toByte()
            }
        }
        return out
    }

    fun formatGrouped(normalized: String): String {
        val sb = StringBuilder(normalized.length + normalized.length / 4)
        for (i in normalized.indices) {
            if (i > 0 && i % 4 == 0) sb.append('-')
            sb.append(normalized[i])
        }
        return sb.toString()
    }
}
