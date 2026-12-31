package com.offotp.core

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * 解析后的 OFFOTP 密钥载荷（含版本、发行方标签、160-bit 主密钥与派生公开元信息）。
 * 禁止在 toString() 中输出完整密钥。
 */
class KeyPayload private constructor(
    val version: Byte,
    private val issuerTagBytes: ByteArray,
    private val masterSecretBytes: ByteArray,
    private val checksumBytes: ByteArray,
    val keyId: String,
    val fingerprint: String
) : AutoCloseable {

    fun issuerTagCopy(): ByteArray = issuerTagBytes.copyOf()
    fun issuerTagHex(): String = CryptoUtils.toHex(issuerTagBytes)
    fun masterSecretCopy(): ByteArray = masterSecretBytes.copyOf()
    internal fun borrowMasterSecret(): ByteArray = masterSecretBytes
    internal fun borrowIssuerTag(): ByteArray = issuerTagBytes

    /** 返回 30 字节完整编码字符串（仅在用户主动显式查看/导出时调用） */
    fun toEncodedString(): String {
        val payload = ByteArray(OffOtpSpec.PAYLOAD_BYTES)
        try {
            payload[0] = version
            System.arraycopy(issuerTagBytes, 0, payload, 1, OffOtpSpec.ISSUER_TAG_BYTES)
            System.arraycopy(masterSecretBytes, 0, payload, 6, OffOtpSpec.MASTER_SECRET_BYTES)
            System.arraycopy(checksumBytes, 0, payload, 26, OffOtpSpec.CHECKSUM_BYTES)
            return CrockfordBase32.encodeGrouped(payload)
        } finally {
            CryptoUtils.wipe(payload)
        }
    }

    /** 构造离线二维码载荷 URI：offotp://v1?k=<48字符>&label=<可选> */
    fun toOfflineQrUri(label: String? = null): String {
        val keyStr = toEncodedString()
        val cleanLabel = label?.trim()?.take(OffOtpSpec.MAX_LABEL_LENGTH)
        return if (cleanLabel.isNullOrEmpty()) {
            "${OffOtpSpec.URI_SCHEME}://${OffOtpSpec.URI_HOST_V1}?k=$keyStr"
        } else {
            val enc = URLEncoder.encode(cleanLabel, StandardCharsets.UTF_8.name()).replace("+", "%20")
            "${OffOtpSpec.URI_SCHEME}://${OffOtpSpec.URI_HOST_V1}?k=$keyStr&label=$enc"
        }
    }

    /** 安全脱敏摘要（可用于诊断与日志） */
    override fun toString(): String =
        "KeyPayload(v=$version, keyId=$keyId, fp=$fingerprint, issuerTag=${issuerTagHex()})"

    override fun close() {
        CryptoUtils.wipe(masterSecretBytes, issuerTagBytes, checksumBytes)
    }

    companion object {
        private val secureRandom = SecureRandom()

        /** 使用系统 CSPRNG 离线生成新的 V1 密钥（可指定或随机生成 40-bit 发行方标签） */
        fun generateV1(issuerTag: ByteArray? = null): KeyPayload {
            val tag = if (issuerTag != null) {
                require(issuerTag.size == OffOtpSpec.ISSUER_TAG_BYTES) {
                    "issuerTag must be ${OffOtpSpec.ISSUER_TAG_BYTES} bytes"
                }
                issuerTag.copyOf()
            } else {
                ByteArray(OffOtpSpec.ISSUER_TAG_BYTES).also { secureRandom.nextBytes(it) }
            }
            val secret = ByteArray(OffOtpSpec.MASTER_SECRET_BYTES).also { secureRandom.nextBytes(it) }
            return fromComponents(OffOtpSpec.PROTOCOL_VERSION_V1, tag, secret)
        }

        fun fromComponents(version: Byte, issuerTag: ByteArray, masterSecret: ByteArray): KeyPayload {
            require(issuerTag.size == OffOtpSpec.ISSUER_TAG_BYTES) { "Invalid issuerTag length" }
            require(masterSecret.size == OffOtpSpec.MASTER_SECRET_BYTES) { "Invalid masterSecret length" }
            val body = ByteArray(OffOtpSpec.BODY_BYTES)
            try {
                body[0] = version
                System.arraycopy(issuerTag, 0, body, 1, OffOtpSpec.ISSUER_TAG_BYTES)
                System.arraycopy(masterSecret, 0, body, 6, OffOtpSpec.MASTER_SECRET_BYTES)

                val checksum = computeChecksum(body)
                val (keyId, fingerprint) = computeIdentity(body)
                return KeyPayload(
                    version = version,
                    issuerTagBytes = issuerTag.copyOf(),
                    masterSecretBytes = masterSecret.copyOf(),
                    checksumBytes = checksum,
                    keyId = keyId,
                    fingerprint = fingerprint
                )
            } finally {
                CryptoUtils.wipe(body)
            }
        }

        /**
         * 解析并校验 Crockford Base32 编码密钥字符串。
         * 默认严格仅接受 V1；allowAnyVersion 仅限密码学向量单元测试使用。
         */
        fun parse(encoded: String, allowAnyVersion: Boolean = false): KeyPayload {
            val raw = CrockfordBase32.decodeStrict(encoded, OffOtpSpec.PAYLOAD_BYTES)
            try {
                val version = raw[0]
                val body = raw.copyOfRange(0, OffOtpSpec.BODY_BYTES)
                val providedChk = raw.copyOfRange(OffOtpSpec.BODY_BYTES, OffOtpSpec.PAYLOAD_BYTES)
                val expectedChk = computeChecksum(body)
                try {
                    if (!CryptoUtils.constantTimeEquals(providedChk, expectedChk)) {
                        throw OffOtpException(OffOtpErrorCode.CHECKSUM_MISMATCH)
                    }
                    if (!allowAnyVersion && version != OffOtpSpec.PROTOCOL_VERSION_V1) {
                        throw OffOtpException(OffOtpErrorCode.UNSUPPORTED_VERSION)
                    }
                    val issuerTag = raw.copyOfRange(1, 6)
                    val secret = raw.copyOfRange(6, 26)
                    val (keyId, fingerprint) = computeIdentity(body)
                    return KeyPayload(
                        version = version,
                        issuerTagBytes = issuerTag,
                        masterSecretBytes = secret,
                        checksumBytes = providedChk,
                        keyId = keyId,
                        fingerprint = fingerprint
                    )
                } finally {
                    CryptoUtils.wipe(body, expectedChk)
                }
            } finally {
                CryptoUtils.wipe(raw)
            }
        }

        /**
         * 解析离线二维码载荷 URI 或纯 Crockford 密钥文本。
         * 仅接受 offotp://v1?k=...&label=... 或原始 48 字符 Crockford 串。
         */
        fun parseInputOrUri(rawInput: String): ParsedImport {
            val trimmed = rawInput.trim()
            if (trimmed.contains("://")) {
                val uri = try {
                    URI(trimmed)
                } catch (_: Exception) {
                    throw OffOtpException(OffOtpErrorCode.INVALID_URI)
                }
                val schemeValid = uri.scheme.equals(OffOtpSpec.URI_SCHEME, ignoreCase = true) ||
                    uri.scheme.equals(OffOtpSpec.URI_SCHEME_KOTP, ignoreCase = true)
                if (!schemeValid ||
                    !uri.host.equals(OffOtpSpec.URI_HOST_V1, ignoreCase = true)
                ) {
                    throw OffOtpException(OffOtpErrorCode.INVALID_URI)
                }
                val query = uri.rawQuery ?: throw OffOtpException(OffOtpErrorCode.INVALID_URI)
                var keyParam: String? = null
                var labelParam: String? = null
                for (pair in query.split('&')) {
                    if (pair.isEmpty()) continue
                    val idx = pair.indexOf('=')
                    if (idx <= 0) throw OffOtpException(OffOtpErrorCode.INVALID_URI)
                    val name = pair.substring(0, idx)
                    val value = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8.name())
                    when (name) {
                        "k" -> keyParam = value
                        "label" -> labelParam = value.trim().take(OffOtpSpec.MAX_LABEL_LENGTH)
                        else -> throw OffOtpException(OffOtpErrorCode.INVALID_URI)
                    }
                }
                val k = keyParam ?: throw OffOtpException(OffOtpErrorCode.INVALID_URI)
                return ParsedImport(parse(k), labelParam)
            }
            return ParsedImport(parse(trimmed), null)
        }

        private fun computeChecksum(body: ByteArray): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(OffOtpSpec.KEY_CHK_PREFIX)
            md.update(body)
            return md.digest().copyOfRange(0, OffOtpSpec.CHECKSUM_BYTES)
        }

        private fun computeIdentity(body: ByteArray): Pair<String, String> {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(OffOtpSpec.KEY_FP_PREFIX)
            md.update(body)
            val digest = md.digest()
            val keyId = CryptoUtils.toHex(digest.copyOfRange(0, 16))
            val fp = CrockfordBase32.encodeGrouped(digest.copyOfRange(0, 5))
            return keyId to fp
        }
    }
}

data class ParsedImport(
    val payload: KeyPayload,
    val suggestedLabel: String?
)
