package com.offotp.client.state

import com.offotp.client.platform.PlatformBridge
import com.offotp.client.vault.TokenEntryKind
import com.offotp.client.vault.VaultRepository
import com.offotp.core.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.time.Instant

enum class TokenFilter {
    ALL,
    KOTP_ONLY,
    STANDARD_ONLY
}

/**
 * 跨平台使用方客户端共享状态控制器（Android 与 Windows/Linux 复用 100% 本地动态码业务逻辑）。
 */
class AppController(
    val platform: PlatformBridge,
    private val vault: VaultRepository,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    private val systemClockMillis: () -> Long = { System.currentTimeMillis() }
) : AutoCloseable {

    data class LiveOtpItem(
        val keyId: String,
        val label: String,
        val fingerprint: String,
        val issuerTagHex: String,
        val version: Int,
        val addedUtcSec: Long,
        val code: String,
        val remainingSeconds: Int,
        val progress: Float,
        val counter: Long,
        val kind: TokenEntryKind = TokenEntryKind.KOTP,
        val issuer: String = "",
        val accountName: String = "",
        val algorithm: StandardOtpAlgorithm = StandardOtpAlgorithm.SHA1,
        val digits: Int = 6,
        val periodSec: Int = 30
    )

    data class ClipboardNotice(
        val label: String,
        val remainingClearSec: Int,
        val copiedCodeRef: String
    )

    data class ClientUiState(
        val locked: Boolean = false,
        val appLockEnabled: Boolean = false,
        val items: List<LiveOtpItem> = emptyList(),
        val selectedKeyId: String? = null,
        val searchQuery: String = "",
        val tokenFilter: TokenFilter = TokenFilter.ALL,
        val clockWarning: Boolean = false,
        val effectiveUtcSec: Long = 0L,
        val remainingSeconds: Int = 30,
        val progress: Float = 1f,
        val screenCaptureProtected: Boolean = true,
        val forceHighSensitivityScreenProtection: Boolean = false,
        val clipboardNotice: ClipboardNotice? = null,
        val bannerMessage: String? = null,
        val bannerIsError: Boolean = false
    ) {
        val filteredItems: List<LiveOtpItem>
            get() {
                val q = searchQuery.trim().lowercase()
                return items.filter { item ->
                    val kindOk = when (tokenFilter) {
                        TokenFilter.ALL -> true
                        TokenFilter.KOTP_ONLY -> item.kind == TokenEntryKind.KOTP
                        TokenFilter.STANDARD_ONLY -> item.kind != TokenEntryKind.KOTP
                    }
                    if (!kindOk) return@filter false
                    if (q.isEmpty()) return@filter true
                    item.label.lowercase().contains(q) ||
                        item.fingerprint.lowercase().contains(q) ||
                        item.issuerTagHex.lowercase().contains(q) ||
                        item.issuer.lowercase().contains(q) ||
                        item.accountName.lowercase().contains(q)
                }
            }
    }

    private val _state = MutableStateFlow(ClientUiState())
    val state: StateFlow<ClientUiState> = _state.asStateFlow()

    private var tickerJob: Job? = null
    private var clipboardClearJob: Job? = null
    private var clipboardBannerDismissJob: Job? = null
    private var bannerAutoDismissJob: Job? = null

    init {
        val settings = vault.loadSettings()
        val unlocked = vault.tryAutoUnlockIfNoAppLock()
        _state.value = ClientUiState(
            locked = !unlocked,
            appLockEnabled = settings.appLockEnabled,
            screenCaptureProtected = settings.screenCaptureProtected,
        )
        applyEffectiveScreenProtection()
        if (unlocked) refreshCodes()
        startTicker()
    }

    private fun startTicker() {
        tickerJob?.cancel()
        tickerJob = scope.launch {
            while (isActive) {
                refreshCodes()
                delay(500L)
            }
        }
    }

    @Synchronized
    fun refreshCodes() {
        if (!vault.isUnlocked()) return
        val st = _state.value
        val utcSec = (systemClockMillis() / 1000L).coerceAtLeast(0L)
        val elapsed = (utcSec % OffOtpSpec.STEP_SECONDS).toInt()
        val rem = (OffOtpSpec.STEP_SECONDS - elapsed).toInt()
        val prog = rem.toFloat() / OffOtpSpec.STEP_SECONDS.toFloat()

        val stored = vault.listEntries()
        val live = stored.map { entry ->
            when (entry.kind) {
                TokenEntryKind.KOTP -> {
                    KeyPayload.parse(entry.encodedKey).use { payload ->
                        val gen = OffOtpEngine.generate(payload, utcSec)
                        LiveOtpItem(
                            keyId = entry.keyId,
                            label = entry.label,
                            fingerprint = entry.fingerprint,
                            issuerTagHex = entry.issuerTagHex,
                            version = entry.version,
                            addedUtcSec = entry.addedUtcSec,
                            code = gen.code,
                            remainingSeconds = gen.remainingSeconds,
                            progress = gen.remainingSeconds.toFloat() / OffOtpSpec.STEP_SECONDS.toFloat(),
                            counter = gen.counter,
                            kind = TokenEntryKind.KOTP,
                            digits = OffOtpSpec.DIGITS,
                            periodSec = OffOtpSpec.STEP_SECONDS.toInt()
                        )
                    }
                }
                TokenEntryKind.STANDARD_TOTP -> {
                    val acc = StandardOtpAccount(
                        type = StandardOtpType.TOTP,
                        secretBase32 = entry.encodedKey,
                        issuer = entry.issuer,
                        accountName = entry.accountName,
                        algorithm = entry.algorithm,
                        digits = entry.digits,
                        periodSec = entry.periodSec
                    )
                    val gen = StandardOtpEngine.generateTotp(acc, utcSec)
                    LiveOtpItem(
                        keyId = entry.keyId,
                        label = entry.label,
                        fingerprint = entry.fingerprint,
                        issuerTagHex = "",
                        version = 0,
                        addedUtcSec = entry.addedUtcSec,
                        code = gen.code,
                        remainingSeconds = gen.remainingSeconds,
                        progress = gen.remainingSeconds.toFloat() / entry.periodSec.toFloat(),
                        counter = gen.counter,
                        kind = TokenEntryKind.STANDARD_TOTP,
                        issuer = entry.issuer,
                        accountName = entry.accountName,
                        algorithm = entry.algorithm,
                        digits = entry.digits,
                        periodSec = entry.periodSec
                    )
                }
                TokenEntryKind.STANDARD_HOTP -> {
                    val acc = StandardOtpAccount(
                        type = StandardOtpType.HOTP,
                        secretBase32 = entry.encodedKey,
                        issuer = entry.issuer,
                        accountName = entry.accountName,
                        algorithm = entry.algorithm,
                        digits = entry.digits,
                        counter = entry.counter
                    )
                    val code = StandardOtpEngine.generateHotp(acc, entry.counter)
                    LiveOtpItem(
                        keyId = entry.keyId,
                        label = entry.label,
                        fingerprint = entry.fingerprint,
                        issuerTagHex = "",
                        version = 0,
                        addedUtcSec = entry.addedUtcSec,
                        code = code,
                        remainingSeconds = 0,
                        progress = 1f,
                        counter = entry.counter,
                        kind = TokenEntryKind.STANDARD_HOTP,
                        issuer = entry.issuer,
                        accountName = entry.accountName,
                        algorithm = entry.algorithm,
                        digits = entry.digits,
                        periodSec = 0
                    )
                }
            }
        }
        val selected = st.selectedKeyId?.takeIf { id -> live.any { it.keyId == id } } ?: live.firstOrNull()?.keyId
        _state.update {
            it.copy(
                items = live,
                selectedKeyId = selected,
                clockWarning = utcSec < 1767225600L || utcSec + 2 < st.effectiveUtcSec,
                effectiveUtcSec = maxOf(utcSec, st.effectiveUtcSec),
                remainingSeconds = rem,
                progress = prog
            )
        }
    }

    fun unlock(passphrase: String): Boolean {
        val chars = passphrase.toCharArray()
        return try {
            vault.unlockWithPassphrase(chars)
            _state.update { it.copy(locked = false, bannerMessage = null, bannerIsError = false) }
            refreshCodes()
            true
        } catch (e: OffOtpException) {
            setBanner(e.errorCode.userMessage, isError = true)
            false
        } catch (_: Exception) {
            setBanner("本地口令库不可读，请检查存储或从副本恢复。", true)
            false
        } finally {
            CryptoUtils.wipe(chars)
        }
    }

    @Synchronized
    fun lockVault() {
        if (!_state.value.appLockEnabled) return
        vault.lockNow()
        _state.update { it.copy(locked = true, items = emptyList(), selectedKeyId = null) }
    }

    fun selectKey(keyId: String) {
        _state.update { it.copy(selectedKeyId = keyId) }
    }

    fun setSearchQuery(q: String) {
        _state.update { it.copy(searchQuery = q) }
    }

    fun setTokenFilter(filter: TokenFilter) {
        _state.update { it.copy(tokenFilter = filter) }
    }

    /** 兼容入口：支持 KOTP、标准 otpauth:// 以及谷歌批量迁移 otpauth-migration:// */
    fun importKey(rawInput: String, label: String?): Boolean {
        return try {
            val utcSec = (systemClockMillis() / 1000L).coerceAtLeast(0L)
            val res = vault.importSmart(rawInput, label, utcSec)
            refreshCodes()
            val first = res.imported.firstOrNull()
            val msg = when {
                res.imported.size > 1 ->
                    "已批量导入 ${res.imported.size} 个谷歌验证器账号" +
                        if (res.duplicateSkippedCount > 0) "（跳过重复 ${res.duplicateSkippedCount} 个）" else ""
                first != null -> {
                    val tag = when (first.kind) {
                        TokenEntryKind.KOTP -> "KOTP"
                        TokenEntryKind.STANDARD_TOTP -> "TOTP"
                        TokenEntryKind.STANDARD_HOTP -> "HOTP"
                    }
                    "已安全导入 [$tag]「${first.label}」（短指纹 ${first.fingerprint}）"
                }
                else -> "未新增条目（跳过重复 ${res.duplicateSkippedCount} 个）"
            }
            _state.update {
                it.copy(
                    selectedKeyId = first?.keyId ?: it.selectedKeyId
                )
            }
            setBanner(msg, isError = false)
            true
        } catch (e: OffOtpException) {
            setBanner("${e.errorCode.code}：${e.errorCode.userMessage}", isError = true)
            false
        } catch (e: IllegalArgumentException) {
            setBanner("导入失败：${e.message ?: "格式不符合 KOTP 或谷歌身份验证器规范"}", isError = true)
            false
        } catch (_: Exception) {
            setBanner("导入失败：输入格式不符合 KOTP 或谷歌身份验证器规范", isError = true)
            false
        }
    }

    fun importStandardManual(
        type: StandardOtpType,
        secretBase32: String,
        issuer: String,
        accountName: String,
        algorithm: StandardOtpAlgorithm = StandardOtpAlgorithm.SHA1,
        digits: Int = 6,
        periodSec: Int = 30,
        counter: Long = 0L
    ): Boolean {
        return try {
            val utcSec = (systemClockMillis() / 1000L).coerceAtLeast(0L)
            val entry = vault.importStandardManual(
                type = type,
                secretBase32 = secretBase32,
                issuer = issuer,
                accountName = accountName,
                algorithm = algorithm,
                digits = digits,
                periodSec = periodSec,
                counter = counter,
                nowUtcSec = utcSec
            )
            refreshCodes()
            _state.update {
                it.copy(
                    selectedKeyId = entry.keyId
                )
            }
            setBanner("已安全导入 [${type.name}]「${entry.label}」", isError = false)
            true
        } catch (e: OffOtpException) {
            setBanner("${e.errorCode.code}：${e.errorCode.userMessage}", isError = true)
            false
        } catch (e: Exception) {
            setBanner("导入失败：${e.message ?: "请检查标准 Base32 密钥与参数"}", isError = true)
            false
        }
    }

    fun incrementHotp(keyId: String) {
        val next = vault.incrementHotpCounter(keyId)
        if (next != null) {
            refreshCodes()
            setBanner("HOTP 计数已递增至 #$next", isError = false)
        }
    }

    fun deleteKey(keyId: String) {
        val target = _state.value.items.firstOrNull { it.keyId == keyId }
        if (vault.deleteKey(keyId)) {
            refreshCodes()
            setBanner("已删除密钥「${target?.label ?: keyId.take(8)}」", isError = false)
        }
    }

    fun renameKey(keyId: String, newLabel: String) {
        vault.renameKey(keyId, newLabel)
        refreshCodes()
        setBanner("已更新密钥标签", isError = false)
    }

    /** 复制动态口令或任意敏感文本：顶部横幅 3 秒自动消失（可点“好”关闭），后台 30 秒到期自动清空剪贴板 */
    fun copyOtpCode(item: LiveOtpItem) {
        val clearAfterSec = if (item.kind == TokenEntryKind.STANDARD_HOTP) 30 else item.remainingSeconds.coerceIn(10, 30)
        copySensitiveText(label = item.label, text = item.code, clearAfterSec = clearAfterSec)
    }

    fun copySensitiveText(label: String, text: String, clearAfterSec: Int = 30) {
        platform.copySensitiveToClipboard(text)
        clipboardClearJob?.cancel()
        clipboardBannerDismissJob?.cancel()
        val secs = clearAfterSec.coerceIn(10, 60)
        _state.update {
            it.copy(
                clipboardNotice = ClipboardNotice(
                    label = label,
                    remainingClearSec = secs,
                    copiedCodeRef = text
                )
            )
        }
        // 顶部复制提示横幅 3 秒后自动收起
        clipboardBannerDismissJob = scope.launch {
            delay(3000L)
            _state.update { it.copy(clipboardNotice = null) }
        }
        // 后台剪贴板到期自动清空保护照常静默执行
        clipboardClearJob = scope.launch {
            delay(secs * 1000L)
            platform.clearClipboardIfMatches(text)
        }
    }

    fun dismissClipboardNotice() {
        clipboardBannerDismissJob?.cancel()
        _state.update { it.copy(clipboardNotice = null) }
    }

    fun clearClipboardNow() {
        val notice = _state.value.clipboardNotice
        clipboardBannerDismissJob?.cancel()
        clipboardClearJob?.cancel()
        if (notice != null) {
            platform.clearClipboardIfMatches(notice.copiedCodeRef)
        }
        _state.update { it.copy(clipboardNotice = null) }
    }

    fun setUserScreenCaptureProtection(enabled: Boolean) {
        val updated = vault.loadSettings().copy(screenCaptureProtected = enabled)
        vault.saveSettings(updated)
        _state.update { it.copy(screenCaptureProtected = enabled) }
        applyEffectiveScreenProtection()
    }

    /** 进入高敏页面（导入/详情/密码库详情）时强制开启防截屏，不受用户总开关影响 */
    fun setHighSensitivityPageActive(active: Boolean) {
        _state.update { it.copy(forceHighSensitivityScreenProtection = active) }
        applyEffectiveScreenProtection()
    }

    private fun applyEffectiveScreenProtection() {
        val st = _state.value
        platform.setScreenCaptureProtected(st.screenCaptureProtected || st.forceHighSensitivityScreenProtection)
    }

    fun setAppLockPassphrase(newPass: String): Boolean {
        val chars = newPass.toCharArray()
        return try {
            vault.enableOrChangeAppLock(chars)
            _state.update { it.copy(appLockEnabled = true) }
            setBanner("已启用应用锁并使用新口令重加密本地金库", isError = false)
            true
        } catch (e: Exception) {
            setBanner(e.message ?: "口令设置失败", isError = true)
            false
        } finally {
            CryptoUtils.wipe(chars)
        }
    }

    fun disableAppLock() {
        vault.disableAppLock()
        _state.update { it.copy(appLockEnabled = false) }
        setBanner("已关闭应用锁（密钥仍以本地设备密钥加密保存）", isError = false)
    }

    fun exportEncryptedVault(exportPassphrase: String): ByteArray? {
        val chars = exportPassphrase.toCharArray()
        return try {
            vault.exportEncryptedBackup(chars)
        } catch (e: Exception) {
            setBanner(e.message ?: "导出失败", isError = true)
            null
        } finally {
            CryptoUtils.wipe(chars)
        }
    }

    fun importEncryptedVault(bytes: ByteArray, exportPassphrase: String): Boolean {
        val chars = exportPassphrase.toCharArray()
        return try {
            val summary = vault.importEncryptedBackup(bytes, chars)
            refreshCodes()
            setBanner("备份导入完成：新增 ${summary.importedCount} 枚，跳过重复 ${summary.duplicateSkippedCount} 枚", isError = false)
            true
        } catch (e: OffOtpException) {
            setBanner("${e.errorCode.code}：${e.errorCode.userMessage}", isError = true)
            false
        } finally {
            CryptoUtils.wipe(chars)
        }
    }

    fun fileFailure() = setBanner("无法读写备份，请检查文件权限与存储空间", true)

    fun dismissBanner() {
        bannerAutoDismissJob?.cancel()
        _state.update { it.copy(bannerMessage = null, bannerIsError = false) }
    }

    private fun setBanner(msg: String, isError: Boolean) {
        bannerAutoDismissJob?.cancel()
        _state.update { it.copy(bannerMessage = msg, bannerIsError = isError) }
        bannerAutoDismissJob = scope.launch {
            delay(3000L)
            _state.update { st ->
                if (st.bannerMessage == msg) st.copy(bannerMessage = null, bannerIsError = false) else st
            }
        }
    }

    override fun close() {
        tickerJob?.cancel()
        clipboardClearJob?.cancel()
        clipboardBannerDismissJob?.cancel()
        bannerAutoDismissJob?.cancel()
        scope.cancel()
        vault.lockNow()
    }
}
