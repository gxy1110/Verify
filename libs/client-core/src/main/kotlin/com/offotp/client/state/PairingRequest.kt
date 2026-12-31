package com.offotp.client.state

import com.offotp.core.KeyPayload
import com.offotp.core.StandardOtpEngine
import com.offotp.core.StandardOtpType

enum class PairingKind {
    KOTP,
    TOTP,
    HOTP,
    MIGRATION
}

/**
 * 统一的外部配对请求模型：
 * - 支持通用深链（kotp://v1、offotp://v1、otpauth://、otpauth-migration://）
 * - 支持从已验证的同机应用通道（如 GridLens）构造
 * 任何外部传入的配对链接都必须先经此解析校验并向用户展示核对页，禁止静默导入。
 */
data class PairingRequest(
    val uri: String,
    val label: String,
    val checkCode: String,
    val kind: PairingKind,
    val accountCount: Int = 1,
    val sourceHint: String? = null
) {
    companion object {
        private const val MAX_SINGLE_URI_LENGTH = 1024
        private const val MAX_MIGRATION_URI_LENGTH = 8192

        fun fromGridLens(request: GridLensRequest): PairingRequest = PairingRequest(
            uri = request.uri,
            label = request.label,
            checkCode = request.fingerprint,
            kind = PairingKind.KOTP,
            accountCount = 1,
            sourceHint = "来自本机应用"
        )

        fun parse(rawUri: String, sourceHint: String? = null): PairingRequest? = runCatching {
            val trimmed = rawUri.trim()
            if (trimmed.isEmpty()) return null

            when {
                trimmed.startsWith("kotp://", ignoreCase = true) ||
                    trimmed.startsWith("offotp://", ignoreCase = true) -> {
                    if (trimmed.length > MAX_SINGLE_URI_LENGTH) return null
                    val parsed = KeyPayload.parseInputOrUri(trimmed)
                    try {
                        PairingRequest(
                            uri = trimmed,
                            label = parsed.suggestedLabel?.takeIf { it.isNotBlank() } ?: "新验证条目",
                            checkCode = parsed.payload.fingerprint,
                            kind = PairingKind.KOTP,
                            accountCount = 1,
                            sourceHint = sourceHint
                        )
                    } finally {
                        parsed.payload.close()
                    }
                }

                trimmed.startsWith("otpauth://", ignoreCase = true) -> {
                    if (trimmed.length > MAX_SINGLE_URI_LENGTH) return null
                    val acc = StandardOtpEngine.parseOtpAuthUri(trimmed)
                    val (_, fp) = acc.computeIdentity()
                    PairingRequest(
                        uri = trimmed,
                        label = acc.displayLabel().takeIf { it.isNotBlank() } ?: "新验证条目",
                        checkCode = fp,
                        kind = if (acc.type == StandardOtpType.HOTP) PairingKind.HOTP else PairingKind.TOTP,
                        accountCount = 1,
                        sourceHint = sourceHint
                    )
                }

                trimmed.startsWith("otpauth-migration://", ignoreCase = true) -> {
                    if (trimmed.length > MAX_MIGRATION_URI_LENGTH) return null
                    val list = StandardOtpEngine.parseMigrationUri(trimmed)
                    if (list.isEmpty()) return null
                    val firstLabel = list.first().displayLabel().takeIf { it.isNotBlank() } ?: "批量导入条目"
                    val displayLabel = if (list.size == 1) firstLabel else "$firstLabel 等 ${list.size} 项"
                    val (_, fp) = list.first().computeIdentity()
                    PairingRequest(
                        uri = trimmed,
                        label = displayLabel,
                        checkCode = fp,
                        kind = PairingKind.MIGRATION,
                        accountCount = list.size,
                        sourceHint = sourceHint
                    )
                }

                else -> null
            }
        }.getOrNull()
    }
}
