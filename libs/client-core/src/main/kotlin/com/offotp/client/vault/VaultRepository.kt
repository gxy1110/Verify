package com.offotp.client.vault

import com.offotp.client.platform.PlatformBridge
import com.offotp.core.*
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.util.Properties

enum class TokenEntryKind {
    KOTP,
    STANDARD_TOTP,
    STANDARD_HOTP
}

/**
 * 本地加密金库与脱敏配置仓库（支持 KOTP 与标准 Google Authenticator TOTP/HOTP）。
 * - 密钥全部存于加密容器 vault.kotp（Argon2id + AES-256-GCM + AAD）
 * - 支持 V2 JSON 载荷（同时 100% 向前兼容读取 V1 TSV 格式）
 * - 支持加密全量导出与合并导入（自动查重）
 */
class VaultRepository(
    private val platform: PlatformBridge,
    private val kdfProfile: VaultCrypto.KdfProfile = VaultCrypto.MOBILE_BALANCED_PROFILE
) {
    data class StoredKeyEntry(
        val keyId: String,
        val fingerprint: String,
        val issuerTagHex: String,
        val version: Int,
        val label: String,
        val encodedKey: String,
        val addedUtcSec: Long,
        val kind: TokenEntryKind = TokenEntryKind.KOTP,
        val issuer: String = "",
        val accountName: String = "",
        val algorithm: StandardOtpAlgorithm = StandardOtpAlgorithm.SHA1,
        val digits: Int = 6,
        val periodSec: Int = 30,
        val counter: Long = 0L
    )

    data class ClientSettings(
        val screenCaptureProtected: Boolean = true, // Android 默认开启 FLAG_SECURE
        val appLockEnabled: Boolean = false
    )

    data class BackupImportSummary(
        val importedCount: Int,
        val duplicateSkippedCount: Int
    )

    data class SmartImportResult(
        val imported: List<StoredKeyEntry>,
        val duplicateSkippedCount: Int
    )

    private val dataDir: Path = platform.getAppDataDir().also { Files.createDirectories(it) }
    private val vaultFile: Path = dataDir.resolve("vault.kotp")
    private val autoKeyFile: Path = dataDir.resolve(".local-device-key")
    private val settingsFile: Path = dataDir.resolve("settings.properties")

    private var activePassphrase: CharArray? = null
    private var entriesCache: MutableList<StoredKeyEntry> = mutableListOf()

    @Synchronized
    fun loadSettings(): ClientSettings {
        if (!Files.exists(settingsFile)) {
            return ClientSettings(appLockEnabled = !Files.exists(autoKeyFile) && Files.exists(vaultFile))
        }
        val props = Properties()
        Files.newInputStream(settingsFile).use { props.load(it) }
        return ClientSettings(
            screenCaptureProtected = props.getProperty("screenCaptureProtected", "true").toBoolean(),
            appLockEnabled = props.getProperty("appLockEnabled", "false").toBoolean()
        )
    }

    @Synchronized
    fun saveSettings(settings: ClientSettings) {
        val props = Properties().apply {
            setProperty("screenCaptureProtected", settings.screenCaptureProtected.toString())
            setProperty("appLockEnabled", settings.appLockEnabled.toString())
        }
        val tmp = dataDir.resolve("settings.properties.tmp")
        Files.newOutputStream(tmp).use { props.store(it, "KOTP non-secret client preferences") }
        Files.move(tmp, settingsFile, StandardCopyOption.REPLACE_EXISTING)
    }

    @Synchronized
    fun isAppLockEnabled(): Boolean = loadSettings().appLockEnabled

    @Synchronized
    fun isUnlocked(): Boolean = activePassphrase != null

    /** 若未设应用锁，自动使用本地随机密钥解锁/初始化空金库 */
    @Synchronized
    fun tryAutoUnlockIfNoAppLock(): Boolean {
        if (isAppLockEnabled()) return false
        if (Files.notExists(vaultFile)) check(Files.notExists(autoKeyFile) && Files.notExists(settingsFile)) { "口令库文件丢失" }
        else check(Files.exists(autoKeyFile)) { "本地密钥丢失" }
        val autoPass = loadOrCreateAutoKey()
        unlockWithPassphrase(autoPass)
        return true
    }

    @Synchronized
    fun unlockWithPassphrase(passphrase: CharArray): List<StoredKeyEntry> {
        val passCopy = passphrase.copyOf()
        if (Files.notExists(vaultFile)) {
            check(!isAppLockEnabled()) { "口令库文件丢失" }
            activePassphrase?.let { CryptoUtils.wipe(it) }
            activePassphrase = passCopy
            entriesCache = mutableListOf()
            persistVaultLocked()
            return emptyList()
        }
        val bytes = Files.readAllBytes(vaultFile)
        val plain = VaultCrypto.decrypt(bytes, passCopy)
        try {
            val loaded = deserializeEntries(plain)
            activePassphrase?.let { CryptoUtils.wipe(it) }
            activePassphrase = passCopy
            entriesCache = loaded.toMutableList()
            return entriesCache.toList()
        } finally {
            CryptoUtils.wipe(plain)
        }
    }

    @Synchronized
    fun lockNow() {
        activePassphrase?.let { CryptoUtils.wipe(it) }
        activePassphrase = null
        entriesCache.clear()
    }

    @Synchronized
    fun listEntries(): List<StoredKeyEntry> {
        ensureUnlocked()
        return entriesCache.toList()
    }

    /** 导入单枚 KOTP 密钥（支持 48 位 Crockford、offotp://v1、kotp://v1） */
    @Synchronized
    fun importKey(rawInput: String, customLabel: String?, nowUtcSec: Long = System.currentTimeMillis() / 1000L): StoredKeyEntry {
        ensureUnlocked()
        val parsed = KeyPayload.parseInputOrUri(rawInput)
        parsed.payload.use { payload ->
            if (entriesCache.any { it.keyId == payload.keyId }) {
                throw OffOtpException(OffOtpErrorCode.DUPLICATE_KEY)
            }
            val label = customLabel?.trim()?.takeIf { it.isNotEmpty() }
                ?: parsed.suggestedLabel?.takeIf { it.isNotEmpty() }
                ?: "KOTP 口令 ${entriesCache.size + 1}"
            val entry = StoredKeyEntry(
                keyId = payload.keyId,
                fingerprint = payload.fingerprint,
                issuerTagHex = payload.issuerTagHex(),
                version = payload.version.toInt() and 0xFF,
                label = label.take(OffOtpSpec.MAX_LABEL_LENGTH),
                encodedKey = payload.toEncodedString(),
                addedUtcSec = nowUtcSec,
                kind = TokenEntryKind.KOTP
            )
            entriesCache.add(0, entry)
            persistVaultLocked()
            return entry
        }
    }

    /**
     * 智能识别并导入：
     * - otpauth-migration://offline?data=... （谷歌身份验证器批量迁移）
     * - otpauth://totp/... 与 otpauth://hotp/... （标准谷歌身份验证器）
     * - offotp://v1 / kotp://v1 / 48 位 Crockford Base32 （KOTP 自定义离线算法）
     */
    @Synchronized
    fun importSmart(
        rawInput: String,
        customLabel: String? = null,
        nowUtcSec: Long = System.currentTimeMillis() / 1000L
    ): SmartImportResult {
        ensureUnlocked()
        val trimmed = rawInput.trim()
        return when {
            trimmed.startsWith("otpauth-migration://", ignoreCase = true) -> {
                val accounts = StandardOtpEngine.parseMigrationUri(trimmed)
                importStandardAccounts(accounts, customLabel = null, nowUtcSec = nowUtcSec)
            }
            trimmed.startsWith("otpauth://", ignoreCase = true) -> {
                val account = StandardOtpEngine.parseOtpAuthUri(trimmed)
                val res = importStandardAccounts(listOf(account), customLabel = customLabel, nowUtcSec = nowUtcSec)
                if (res.imported.isEmpty() && res.duplicateSkippedCount > 0) {
                    throw OffOtpException(OffOtpErrorCode.DUPLICATE_KEY)
                }
                res
            }
            else -> {
                val entry = importKey(trimmed, customLabel, nowUtcSec)
                SmartImportResult(listOf(entry), 0)
            }
        }
    }

    /** 手工导入标准 Google Authenticator TOTP / HOTP 账号 */
    @Synchronized
    fun importStandardManual(
        type: StandardOtpType,
        secretBase32: String,
        issuer: String,
        accountName: String,
        algorithm: StandardOtpAlgorithm = StandardOtpAlgorithm.SHA1,
        digits: Int = 6,
        periodSec: Int = 30,
        counter: Long = 0L,
        nowUtcSec: Long = System.currentTimeMillis() / 1000L
    ): StoredKeyEntry {
        ensureUnlocked()
        val account = StandardOtpAccount(
            type = type,
            secretBase32 = secretBase32,
            issuer = issuer.trim(),
            accountName = accountName.trim(),
            algorithm = algorithm,
            digits = digits,
            periodSec = periodSec,
            counter = counter
        )
        val res = importStandardAccounts(listOf(account), customLabel = null, nowUtcSec = nowUtcSec)
        if (res.imported.isEmpty()) {
            throw OffOtpException(OffOtpErrorCode.DUPLICATE_KEY)
        }
        return res.imported.first()
    }

    private fun importStandardAccounts(
        accounts: List<StandardOtpAccount>,
        customLabel: String?,
        nowUtcSec: Long
    ): SmartImportResult {
        val added = mutableListOf<StoredKeyEntry>()
        var duplicates = 0
        for (acc in accounts) {
            val (keyId, fp) = acc.computeIdentity()
            if (entriesCache.any { it.keyId == keyId }) {
                duplicates++
                continue
            }
            val label = customLabel?.trim()?.takeIf { it.isNotEmpty() } ?: acc.displayLabel()
            val entry = StoredKeyEntry(
                keyId = keyId,
                fingerprint = fp,
                issuerTagHex = "",
                version = 0,
                label = label.take(OffOtpSpec.MAX_LABEL_LENGTH),
                encodedKey = acc.normalizedSecret,
                addedUtcSec = nowUtcSec,
                kind = if (acc.type == StandardOtpType.TOTP) TokenEntryKind.STANDARD_TOTP else TokenEntryKind.STANDARD_HOTP,
                issuer = acc.issuer.take(OffOtpSpec.MAX_LABEL_LENGTH),
                accountName = acc.accountName.take(OffOtpSpec.MAX_LABEL_LENGTH),
                algorithm = acc.algorithm,
                digits = acc.digits,
                periodSec = acc.periodSec,
                counter = acc.counter
            )
            entriesCache.add(0, entry)
            added.add(entry)
        }
        if (added.isNotEmpty()) persistVaultLocked()
        return SmartImportResult(imported = added, duplicateSkippedCount = duplicates)
    }

    /** 递增 HOTP 条目计数并持久化 */
    @Synchronized
    fun incrementHotpCounter(keyId: String): Long? {
        ensureUnlocked()
        val idx = entriesCache.indexOfFirst { it.keyId == keyId && it.kind == TokenEntryKind.STANDARD_HOTP }
        if (idx < 0) return null
        val next = entriesCache[idx].counter + 1L
        entriesCache[idx] = entriesCache[idx].copy(counter = next)
        persistVaultLocked()
        return next
    }

    @Synchronized
    fun deleteKey(keyId: String): Boolean {
        ensureUnlocked()
        val removed = entriesCache.removeAll { it.keyId == keyId }
        if (removed) persistVaultLocked()
        return removed
    }

    @Synchronized
    fun renameKey(keyId: String, newLabel: String) {
        ensureUnlocked()
        val clean = newLabel.trim().take(OffOtpSpec.MAX_LABEL_LENGTH)
        if (clean.isEmpty()) return
        val idx = entriesCache.indexOfFirst { it.keyId == keyId }
        if (idx >= 0) {
            entriesCache[idx] = entriesCache[idx].copy(label = clean)
            persistVaultLocked()
        }
    }

    /** 开启或修改应用锁口令（立刻用新口令重加密金库，并粉碎旧设备自动密钥文件） */
    @Synchronized
    fun enableOrChangeAppLock(newPassphrase: CharArray) {
        ensureUnlocked()
        require(newPassphrase.size >= 6) { "应用锁口令至少需要 6 位字符" }
        activePassphrase?.let { CryptoUtils.wipe(it) }
        activePassphrase = newPassphrase.copyOf()
        persistVaultLocked()
        shredFile(autoKeyFile)
        saveSettings(loadSettings().copy(appLockEnabled = true))
    }

    /** 关闭应用锁（降级回设备自动随机密钥落盘加密） */
    @Synchronized
    fun disableAppLock() {
        ensureUnlocked()
        val autoPass = loadOrCreateAutoKey()
        activePassphrase?.let { CryptoUtils.wipe(it) }
        activePassphrase = autoPass
        persistVaultLocked()
        saveSettings(loadSettings().copy(appLockEnabled = false))
    }

    /** 使用独立导出密码生成加密金库备份字节 */
    @Synchronized
    fun exportEncryptedBackup(exportPassphrase: CharArray): ByteArray {
        ensureUnlocked()
        require(exportPassphrase.size >= 6) { "导出备份密码至少需要 6 位字符" }
        val plain = serializeEntries(entriesCache)
        return try {
            VaultCrypto.encrypt(plain, exportPassphrase, kdfProfile)
        } finally {
            CryptoUtils.wipe(plain)
        }
    }

    /** 解密外部加密备份并按 keyId 自动查重合并（兼容 V1 与 V2 备份） */
    @Synchronized
    fun importEncryptedBackup(backupBytes: ByteArray, exportPassphrase: CharArray): BackupImportSummary {
        ensureUnlocked()
        val plain = VaultCrypto.decrypt(backupBytes, exportPassphrase)
        try {
            val incoming = deserializeEntries(plain)
            val staged = entriesCache.toMutableList()
            var imported = 0
            var duplicates = 0
            for (item in incoming) {
                when (item.kind) {
                    TokenEntryKind.KOTP -> {
                        KeyPayload.parse(item.encodedKey).use { p ->
                            if (staged.any { it.keyId == p.keyId }) {
                                duplicates++
                            } else {
                                staged.add(
                                    StoredKeyEntry(
                                        keyId = p.keyId,
                                        fingerprint = p.fingerprint,
                                        issuerTagHex = p.issuerTagHex(),
                                        version = p.version.toInt() and 0xFF,
                                        label = item.label.take(OffOtpSpec.MAX_LABEL_LENGTH),
                                        encodedKey = p.toEncodedString(),
                                        addedUtcSec = item.addedUtcSec,
                                        kind = TokenEntryKind.KOTP
                                    )
                                )
                                imported++
                            }
                        }
                    }
                    TokenEntryKind.STANDARD_TOTP, TokenEntryKind.STANDARD_HOTP -> {
                        val acc = StandardOtpAccount(
                            type = if (item.kind == TokenEntryKind.STANDARD_TOTP) StandardOtpType.TOTP else StandardOtpType.HOTP,
                            secretBase32 = item.encodedKey,
                            issuer = item.issuer,
                            accountName = item.accountName,
                            algorithm = item.algorithm,
                            digits = item.digits,
                            periodSec = item.periodSec,
                            counter = item.counter
                        )
                        val (id, fp) = acc.computeIdentity()
                        val index = staged.indexOfFirst { it.keyId == id }
                        if (index >= 0) {
                            val old = staged[index]
                            if (old.kind == TokenEntryKind.STANDARD_HOTP && old.counter < item.counter) {
                                staged[index] = old.copy(counter = item.counter)
                            }
                            duplicates++
                        } else {
                            staged.add(
                                item.copy(
                                    keyId = id,
                                    fingerprint = fp,
                                    encodedKey = acc.normalizedSecret
                                )
                            )
                            imported++
                        }
                    }
                }
            }
            if (staged != entriesCache) {
                persistVaultLocked(staged)
                entriesCache = staged
            }
            return BackupImportSummary(imported, duplicates)
        } finally {
            CryptoUtils.wipe(plain)
        }
    }

    private fun ensureUnlocked() {
        check(activePassphrase != null) { "金库处于锁定状态，请先解锁" }
    }

    private fun persistVaultLocked(entries: List<StoredKeyEntry> = entriesCache) {
        val pass = activePassphrase ?: error("Vault locked")
        val plain = serializeEntries(entries)
        val encrypted = try {
            VaultCrypto.encrypt(plain, pass, kdfProfile)
        } finally {
            CryptoUtils.wipe(plain)
        }
        val tmp = dataDir.resolve("vault.kotp.tmp")
        Files.write(tmp, encrypted)
        platform.restrictFilePermissions(tmp)
        Files.move(tmp, vaultFile, StandardCopyOption.REPLACE_EXISTING)
        platform.restrictFilePermissions(vaultFile)
    }

    private fun loadOrCreateAutoKey(): CharArray {
        if (Files.exists(autoKeyFile)) {
            val hex = String(Files.readAllBytes(autoKeyFile), StandardCharsets.US_ASCII).trim()
            check(hex.length >= 32) { "本地密钥文件损坏" }
            return hex.toCharArray()
        }
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hex = CryptoUtils.toHex(raw)
        CryptoUtils.wipe(raw)
        Files.write(autoKeyFile, hex.toByteArray(StandardCharsets.US_ASCII))
        platform.restrictFilePermissions(autoKeyFile)
        return hex.toCharArray()
    }

    private fun shredFile(path: Path) {
        if (!Files.exists(path)) return
        try {
            val len = Files.size(path).toInt().coerceIn(32, 4096)
            Files.write(path, ByteArray(len))
            Files.deleteIfExists(path)
        } catch (_: Exception) {
        }
    }

    private fun serializeEntries(list: List<StoredKeyEntry>): ByteArray {
        val items = list.map { e ->
            linkedMapOf<String, Any?>(
                "kind" to e.kind.name,
                "keyId" to e.keyId,
                "fingerprint" to e.fingerprint,
                "issuerTagHex" to e.issuerTagHex,
                "version" to e.version,
                "addedUtcSec" to e.addedUtcSec,
                "encodedKey" to e.encodedKey,
                "label" to e.label,
                "issuer" to e.issuer,
                "accountName" to e.accountName,
                "algorithm" to e.algorithm.uriName,
                "digits" to e.digits,
                "periodSec" to e.periodSec,
                "counter" to e.counter
            )
        }
        val doc = linkedMapOf<String, Any?>(
            "schema" to "OFFOTP-ENTRIES-V2",
            "entries" to items
        )
        return SimpleJson.stringify(doc).toByteArray(StandardCharsets.UTF_8)
    }

    private fun deserializeEntries(bytes: ByteArray): List<StoredKeyEntry> {
        val text = String(bytes, StandardCharsets.UTF_8).trim()
        if (text.startsWith("{")) {
            val root = try {
                SimpleJson.parseObject(text)
            } catch (_: Exception) {
                throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
            }
            if (root["schema"] != "OFFOTP-ENTRIES-V2") {
                throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
            }
            val rawEntries = root["entries"] as? List<*>
                ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
            return rawEntries.map { raw ->
                val m = raw as? Map<*, *> ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
                val kind = try {
                    TokenEntryKind.valueOf((m["kind"] as? String) ?: TokenEntryKind.KOTP.name)
                } catch (_: Exception) {
                    throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
                }
                StoredKeyEntry(
                    keyId = (m["keyId"] as? String) ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID),
                    fingerprint = (m["fingerprint"] as? String) ?: "",
                    issuerTagHex = (m["issuerTagHex"] as? String) ?: "",
                    version = (m["version"] as? Number)?.toInt() ?: 1,
                    label = (m["label"] as? String) ?: "",
                    encodedKey = (m["encodedKey"] as? String) ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID),
                    addedUtcSec = (m["addedUtcSec"] as? Number)?.toLong() ?: 0L,
                    kind = kind,
                    issuer = (m["issuer"] as? String) ?: "",
                    accountName = (m["accountName"] as? String) ?: "",
                    algorithm = StandardOtpAlgorithm.parse(m["algorithm"] as? String),
                    digits = (m["digits"] as? Number)?.toInt() ?: 6,
                    periodSec = (m["periodSec"] as? Number)?.toInt() ?: 30,
                    counter = (m["counter"] as? Number)?.toLong() ?: 0L
                )
            }
        }

        // 向前兼容 V1 TSV 金库与备份
        val lines = text.lines().filter { it.isNotBlank() }
        if (lines.isEmpty() || lines[0] != "OFFOTP-ENTRIES-V1") {
            throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
        }
        val out = mutableListOf<StoredKeyEntry>()
        for (i in 1 until lines.size) {
            val parts = lines[i].split('\t', limit = 7)
            if (parts.size != 7) throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
            out.add(
                StoredKeyEntry(
                    keyId = parts[0],
                    fingerprint = parts[1],
                    issuerTagHex = parts[2],
                    version = parts[3].toInt(),
                    addedUtcSec = parts[4].toLong(),
                    encodedKey = parts[5],
                    label = parts[6],
                    kind = TokenEntryKind.KOTP
                )
            )
        }
        return out
    }
}
