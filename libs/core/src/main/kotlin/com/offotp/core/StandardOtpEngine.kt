package com.offotp.core

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 标准 RFC 4648 Base32 编解码器（供标准 Google Authenticator TOTP / HOTP 使用）。
 */
object Rfc4648Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) this[ALPHABET[i].code] = i
    }

    fun normalize(input: String): String {
        val sb = StringBuilder(input.length)
        for (ch in input) {
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-' || ch == '=') continue
            val code = ch.code
            if (code >= 128) throw IllegalArgumentException("标准 Base32 密钥包含非法非 ASCII 字符")
            val upper = if (ch in 'a'..'z') (code - 32).toChar() else ch
            if (DECODE_TABLE[upper.code] < 0) {
                throw IllegalArgumentException("标准 Base32 密钥包含非法字符 '$ch'（仅允许 A-Z 和 2-7）")
            }
            sb.append(upper)
        }
        if (sb.isEmpty()) throw IllegalArgumentException("标准 Base32 密钥不能为空")
        return sb.toString()
    }

    fun decode(input: String): ByteArray {
        val norm = normalize(input)
        val out = ByteArray((norm.length * 5) / 8)
        var buffer = 0
        var bitsLeft = 0
        var pos = 0
        for (ch in norm) {
            buffer = (buffer shl 5) or DECODE_TABLE[ch.code]
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                out[pos++] = ((buffer ushr bitsLeft) and 0xFF).toByte()
            }
        }
        if (pos == 0) throw IllegalArgumentException("标准 Base32 密钥过短")
        return if (pos == out.size) out else out.copyOf(pos)
    }

    fun encode(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                bitsLeft -= 5
                sb.append(ALPHABET[(buffer ushr bitsLeft) and 0x1F])
            }
        }
        if (bitsLeft > 0) {
            sb.append(ALPHABET[(buffer shl (5 - bitsLeft)) and 0x1F])
        }
        return sb.toString()
    }
}

enum class StandardOtpType {
    TOTP,
    HOTP
}

enum class StandardOtpAlgorithm(val jcaName: String, val uriName: String) {
    SHA1("HmacSHA1", "SHA1"),
    SHA256("HmacSHA256", "SHA256"),
    SHA512("HmacSHA512", "SHA512");

    companion object {
        fun parse(raw: String?): StandardOtpAlgorithm = when (raw?.trim()?.uppercase()) {
            null, "", "SHA1", "SHA-1" -> SHA1
            "SHA256", "SHA-256" -> SHA256
            "SHA512", "SHA-512" -> SHA512
            else -> throw IllegalArgumentException("不支持的标准 OTP 摘要算法: $raw")
        }
    }
}

data class StandardOtpAccount(
    val type: StandardOtpType,
    val secretBase32: String,
    val issuer: String = "",
    val accountName: String = "",
    val algorithm: StandardOtpAlgorithm = StandardOtpAlgorithm.SHA1,
    val digits: Int = 6,
    val periodSec: Int = 30,
    val counter: Long = 0L
) {
    val normalizedSecret: String = Rfc4648Base32.normalize(secretBase32)

    init {
        require(digits == 6 || digits == 8) { "标准 OTP 仅支持 6 位或 8 位数字" }
        require(periodSec in 5..300) { "TOTP 步长必须在 5~300 秒之间" }
        require(counter >= 0L) { "HOTP 计数器不得为负数" }
        // 校验解码有效
        val raw = Rfc4648Base32.decode(normalizedSecret)
        CryptoUtils.wipe(raw)
    }

    fun displayLabel(): String {
        val iss = issuer.trim()
        val acc = accountName.trim()
        return when {
            iss.isNotEmpty() && acc.isNotEmpty() && !acc.startsWith("$iss:") -> "$iss ($acc)"
            acc.isNotEmpty() -> acc
            iss.isNotEmpty() -> iss
            else -> "标准验证器"
        }.take(OffOtpSpec.MAX_LABEL_LENGTH)
    }

    /** 派生脱敏唯一 ID 与短指纹（供本地防重与 UI 识别，绝不泄露原始密钥） */
    fun computeIdentity(): Pair<String, String> {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("STDOTP-ID|".toByteArray(StandardCharsets.US_ASCII))
        md.update(type.name.toByteArray(StandardCharsets.US_ASCII))
        md.update('|'.code.toByte())
        md.update(normalizedSecret.toByteArray(StandardCharsets.US_ASCII))
        md.update('|'.code.toByte())
        md.update(algorithm.uriName.toByteArray(StandardCharsets.US_ASCII))
        md.update('|'.code.toByte())
        md.update(digits.toString().toByteArray(StandardCharsets.US_ASCII))
        md.update('|'.code.toByte())
        md.update(periodSec.toString().toByteArray(StandardCharsets.US_ASCII))
        val digest = md.digest()
        val id = "std_" + CryptoUtils.toHex(digest.copyOfRange(0, 16))
        val fp = CrockfordBase32.encodeGrouped(digest.copyOfRange(0, 5))
        return id to fp
    }

    fun toOtpAuthUri(overrideLabel: String? = null): String {
        val typeSeg = if (type == StandardOtpType.TOTP) "totp" else "hotp"
        val pathLabel = (overrideLabel?.trim()?.takeIf { it.isNotEmpty() } ?: displayLabel())
        val encLabel = URLEncoder.encode(pathLabel, StandardCharsets.UTF_8.name()).replace("+", "%20")
        val sb = StringBuilder("otpauth://").append(typeSeg).append('/').append(encLabel)
            .append("?secret=").append(normalizedSecret)
        if (issuer.isNotBlank()) {
            val encIss = URLEncoder.encode(issuer.trim(), StandardCharsets.UTF_8.name()).replace("+", "%20")
            sb.append("&issuer=").append(encIss)
        }
        if (algorithm != StandardOtpAlgorithm.SHA1) {
            sb.append("&algorithm=").append(algorithm.uriName)
        }
        if (digits != 6) {
            sb.append("&digits=").append(digits)
        }
        if (type == StandardOtpType.TOTP && periodSec != 30) {
            sb.append("&period=").append(periodSec)
        }
        if (type == StandardOtpType.HOTP) {
            sb.append("&counter=").append(counter)
        }
        return sb.toString()
    }
}

/**
 * 标准谷歌身份验证器引擎（RFC 6238 TOTP、RFC 4226 HOTP、otpauth:// 及 otpauth-migration:// 批量迁移）。
 * 零网络依赖、零第三方 Protobuf 依赖。
 */
object StandardOtpEngine {

    private val POW10 = intArrayOf(1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000)

    fun generateHotp(
        secretBytes: ByteArray,
        counter: Long,
        algorithm: StandardOtpAlgorithm = StandardOtpAlgorithm.SHA1,
        digits: Int = 6
    ): String {
        require(counter >= 0L) { "HOTP counter must be non-negative" }
        require(digits == 6 || digits == 8) { "Only 6 or 8 digits supported" }
        val counterBe = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(counter).array()
        val mac = Mac.getInstance(algorithm.jcaName)
        mac.init(SecretKeySpec(secretBytes, algorithm.jcaName))
        val hash = mac.doFinal(counterBe)
        try {
            val offset = hash[hash.size - 1].toInt() and 0x0F
            val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
                ((hash[offset + 1].toInt() and 0xFF) shl 16) or
                ((hash[offset + 2].toInt() and 0xFF) shl 8) or
                (hash[offset + 3].toInt() and 0xFF)
            val otp = binary % POW10[digits]
            return otp.toString().padStart(digits, '0')
        } finally {
            CryptoUtils.wipe(hash)
        }
    }

    fun generateHotp(account: StandardOtpAccount, counterOverride: Long = account.counter): String {
        val secret = Rfc4648Base32.decode(account.normalizedSecret)
        return try {
            generateHotp(secret, counterOverride, account.algorithm, account.digits)
        } finally {
            CryptoUtils.wipe(secret)
        }
    }

    fun generateTotp(account: StandardOtpAccount, utcUnixSec: Long): OffOtpEngine.GeneratedCode {
        require(utcUnixSec >= 0L) { "UTC timestamp must be non-negative" }
        val step = account.periodSec.toLong()
        val counter = utcUnixSec / step
        val secret = Rfc4648Base32.decode(account.normalizedSecret)
        val code = try {
            generateHotp(secret, counter, account.algorithm, account.digits)
        } finally {
            CryptoUtils.wipe(secret)
        }
        val elapsed = (utcUnixSec % step).toInt()
        val remaining = (step - elapsed).toInt()
        val start = counter * step
        return OffOtpEngine.GeneratedCode(
            code = code,
            counter = counter,
            remainingSeconds = remaining,
            periodStartUtc = start,
            periodEndUtc = start + step
        )
    }

    /** 兼容 Vaultwarden login.totp 字段（可能是纯 Base32 密钥或完整 otpauth:// URI） */
    fun parseTotpOrRawSecret(raw: String, fallbackLabel: String = ""): StandardOtpAccount {
        val trimmed = raw.trim()
        if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
            return parseOtpAuthUri(trimmed)
        }
        return StandardOtpAccount(
            type = StandardOtpType.TOTP,
            secretBase32 = trimmed,
            accountName = fallbackLabel
        )
    }

    fun parseOtpAuthUri(rawUri: String): StandardOtpAccount {
        val trimmed = rawUri.trim()
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("otpauth URI 格式无效: ${e.message}")
        }
        if (!uri.scheme.equals("otpauth", ignoreCase = true)) {
            throw IllegalArgumentException("仅支持 otpauth:// 协议")
        }
        val type = when (uri.host?.lowercase()) {
            "totp" -> StandardOtpType.TOTP
            "hotp" -> StandardOtpType.HOTP
            else -> throw IllegalArgumentException("不支持的 otpauth 类型: ${uri.host}")
        }
        val rawPath = (uri.rawPath ?: "").removePrefix("/")
        val decodedPath = URLDecoder.decode(rawPath, StandardCharsets.UTF_8.name())
        var pathIssuer = ""
        var accountName = decodedPath
        val colonIdx = decodedPath.indexOf(':')
        if (colonIdx > 0) {
            pathIssuer = decodedPath.substring(0, colonIdx).trim()
            accountName = decodedPath.substring(colonIdx + 1).trim()
        }

        val params = parseQueryParams(uri.rawQuery)
        val secret = params["secret"]?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("otpauth URI 缺少 secret 参数")
        val issuer = params["issuer"]?.trim()?.takeIf { it.isNotEmpty() } ?: pathIssuer
        val algorithm = StandardOtpAlgorithm.parse(params["algorithm"])
        val digits = params["digits"]?.toIntOrNull() ?: 6
        val period = params["period"]?.toIntOrNull() ?: 30
        val counter = params["counter"]?.toLongOrNull() ?: 0L

        return StandardOtpAccount(
            type = type,
            secretBase32 = secret,
            issuer = issuer,
            accountName = accountName,
            algorithm = algorithm,
            digits = digits,
            periodSec = period,
            counter = counter
        )
    }

    /**
     * 解析谷歌身份验证器批量导出二维码：otpauth-migration://offline?data=<base64-protobuf>
     */
    fun parseMigrationUri(rawUri: String): List<StandardOtpAccount> {
        val trimmed = rawUri.trim()
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("谷歌迁移二维码 URI 格式无效: ${e.message}")
        }
        if (!uri.scheme.equals("otpauth-migration", ignoreCase = true)) {
            throw IllegalArgumentException("仅支持 otpauth-migration:// 批量迁移载荷")
        }
        val params = parseQueryParams(uri.rawQuery)
        val dataParam = params["data"]?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("谷歌迁移二维码缺少 data 参数")
        // URLDecoder 可能把未编码的 '+' 转为空格，安全还原
        val cleanedB64 = dataParam.replace(' ', '+').replace('-', '+').replace('_', '/')
        val paddedB64 = when (cleanedB64.length % 4) {
            2 -> "$cleanedB64=="
            3 -> "$cleanedB64="
            else -> cleanedB64
        }
        val payloadBytes = try {
            Base64.getDecoder().decode(paddedB64)
        } catch (e: Exception) {
            throw IllegalArgumentException("谷歌迁移二维码 Base64 解码失败")
        }
        return try {
            decodeMigrationPayloadProtobuf(payloadBytes)
        } finally {
            CryptoUtils.wipe(payloadBytes)
        }
    }

    private fun decodeMigrationPayloadProtobuf(bytes: ByteArray): List<StandardOtpAccount> {
        val reader = ProtoReader(bytes)
        val results = mutableListOf<StandardOtpAccount>()
        while (!reader.isEnd()) {
            val tag = reader.readVarint().toInt()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            if (fieldNum == 1 && wireType == 2) {
                val entryBytes = reader.readLengthDelimited()
                try {
                    results.add(decodeOtpParametersProtobuf(entryBytes))
                } finally {
                    CryptoUtils.wipe(entryBytes)
                }
            } else {
                reader.skipField(wireType)
            }
        }
        if (results.isEmpty()) {
            throw IllegalArgumentException("谷歌迁移二维码未包含任何有效账号条目")
        }
        return results
    }

    private fun decodeOtpParametersProtobuf(bytes: ByteArray): StandardOtpAccount {
        val reader = ProtoReader(bytes)
        var secretBytes: ByteArray? = null
        var name = ""
        var issuer = ""
        var alg = StandardOtpAlgorithm.SHA1
        var digits = 6
        var type = StandardOtpType.TOTP
        var counter = 0L

        while (!reader.isEnd()) {
            val tag = reader.readVarint().toInt()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when {
                fieldNum == 1 && wireType == 2 -> secretBytes = reader.readLengthDelimited()
                fieldNum == 2 && wireType == 2 -> name = String(reader.readLengthDelimited(), StandardCharsets.UTF_8)
                fieldNum == 3 && wireType == 2 -> issuer = String(reader.readLengthDelimited(), StandardCharsets.UTF_8)
                fieldNum == 4 && wireType == 0 -> alg = when (reader.readVarint().toInt()) {
                    0, 1 -> StandardOtpAlgorithm.SHA1
                    2 -> StandardOtpAlgorithm.SHA256
                    3 -> StandardOtpAlgorithm.SHA512
                    else -> throw IllegalArgumentException("迁移条目包含不支持的摘要算法")
                }
                fieldNum == 5 && wireType == 0 -> digits = when (reader.readVarint().toInt()) {
                    0, 1 -> 6
                    2 -> 8
                    else -> 6
                }
                fieldNum == 6 && wireType == 0 -> type = when (reader.readVarint().toInt()) {
                    1 -> StandardOtpType.HOTP
                    else -> StandardOtpType.TOTP
                }
                fieldNum == 7 && wireType == 0 -> counter = reader.readVarint()
                else -> reader.skipField(wireType)
            }
        }

        val rawSecret = secretBytes ?: throw IllegalArgumentException("迁移条目缺少密钥字节")
        try {
            var finalIssuer = issuer.trim()
            var finalAccount = name.trim()
            if (finalIssuer.isEmpty() && finalAccount.contains(':')) {
                val idx = finalAccount.indexOf(':')
                finalIssuer = finalAccount.substring(0, idx).trim()
                finalAccount = finalAccount.substring(idx + 1).trim()
            }
            return StandardOtpAccount(
                type = type,
                secretBase32 = Rfc4648Base32.encode(rawSecret),
                issuer = finalIssuer,
                accountName = finalAccount,
                algorithm = alg,
                digits = digits,
                periodSec = 30,
                counter = counter.coerceAtLeast(0L)
            )
        } finally {
            CryptoUtils.wipe(rawSecret)
        }
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = linkedMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val key = if (idx >= 0) pair.substring(0, idx) else pair
            val rawVal = if (idx >= 0) pair.substring(idx + 1) else ""
            val decodedKey = URLDecoder.decode(key, StandardCharsets.UTF_8.name()).lowercase()
            val decodedVal = URLDecoder.decode(rawVal, StandardCharsets.UTF_8.name())
            map[decodedKey] = decodedVal
        }
        return map
    }

    private class ProtoReader(private val buf: ByteArray) {
        private var pos = 0

        fun isEnd(): Boolean = pos >= buf.size

        fun readVarint(): Long {
            var shift = 0
            var result = 0L
            while (pos < buf.size) {
                val b = buf[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
                if (shift > 63) throw IllegalArgumentException("Protobuf varint 溢出")
            }
            throw IllegalArgumentException("Protobuf varint 意外截断")
        }

        fun readLengthDelimited(): ByteArray {
            val len = readVarint().toInt()
            if (len < 0 || pos + len > buf.size) {
                throw IllegalArgumentException("Protobuf 长度字段越界")
            }
            val slice = buf.copyOfRange(pos, pos + len)
            pos += len
            return slice
        }

        fun skipField(wireType: Int) {
            when (wireType) {
                0 -> readVarint()
                1 -> skipBytes(8)
                2 -> {
                    val len = readVarint().toInt()
                    skipBytes(len)
                }
                5 -> skipBytes(4)
                else -> throw IllegalArgumentException("Protobuf 未知 wireType: $wireType")
            }
        }

        private fun skipBytes(n: Int) {
            if (n < 0 || pos + n > buf.size) throw IllegalArgumentException("Protobuf 跳字节越界")
            pos += n
        }
    }
}
