package com.offotp.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.offotp.client.state.AppController
import com.offotp.client.state.TokenFilter
import com.offotp.client.vault.TokenEntryKind
import com.offotp.core.*

import kotlinx.coroutines.*
import dev.daji.designkit.core.theme.DkTheme
import dev.daji.designkit.core.theme.DkUiMode
import dev.daji.designkit.ui.DkCard
import dev.daji.designkit.ui.DkButton
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.lazy.grid.*
import androidx.compose.foundation.horizontalScroll

enum class MobileTab { TOKENS, SETTINGS }

internal fun formatMobileOtp(code: String): String = when (code.length) {
    6 -> "${code.substring(0, 3)} ${code.substring(3)}"
    8 -> "${code.substring(0, 4)} ${code.substring(4)}"
    else -> code
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MobileApp(
    controller: AppController,
    pendingScannedQr: String?,
    onConsumeScannedQr: () -> Unit,
    onLaunchOfflineQrScan: () -> Unit,
    onExportBackupBytes: (ByteArray) -> Unit,
    onRequestImportBackupFile: (String) -> Unit
) {
    val state by controller.state.collectAsState()
    var activeTab by remember { mutableStateOf(MobileTab.TOKENS) }
    var showImportOverlay by remember { mutableStateOf(false) }

    val uiScope = rememberCoroutineScope()
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("appearance", 0) }
    var miuix by remember { mutableStateOf(prefs.getBoolean("miuix", false)) }
    fun added() {
        controller.setTokenFilter(TokenFilter.ALL)
        controller.setSearchQuery("")
        onConsumeScannedQr()
        activeTab = MobileTab.TOKENS
        showImportOverlay = false
    }
    LaunchedEffect(pendingScannedQr) {
        if (!pendingScannedQr.isNullOrBlank()) showImportOverlay = true
    }
    fun back() { showImportOverlay = false; onConsumeScannedQr() }
    BackHandler(enabled = showImportOverlay) { back() }
    LaunchedEffect(showImportOverlay) { controller.setHighSensitivityPageActive(showImportOverlay) }
    DkTheme(uiMode = if (miuix) DkUiMode.Miuix else DkUiMode.Material) {
        Surface(Modifier.fillMaxSize()) {
            if (state.locked) {
                MobileLockScreen(state.bannerMessage, controller::dismissBanner) { val pass = it; uiScope.launch(Dispatchers.IO) { controller.unlock(pass) } }
                return@Surface
            }
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val wide = maxWidth >= 600.dp
                val showNav = !showImportOverlay
                val tabs = listOf("动态口令" to Icons.Default.Pin, "设置" to Icons.Default.Settings)
                Scaffold(
                    topBar = { TopAppBar(
                        navigationIcon = {
                            if (!showNav) IconButton({ back() }) {
                                Icon(Icons.AutoMirrored.Filled.ArrowBack, "取消添加")
                            }
                        },
                        title = {
                            Column {
                                Text(if (!showNav) "添加条目" else if (activeTab == MobileTab.TOKENS) "Verify" else "设置",
                                    fontWeight = FontWeight.Bold)
                                Text(if (showNav) "离线验证器  ·  本机时间" else "请与来源设备核对编号",
                                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                            }
                        },
                        actions = {
                            if (showNav && state.appLockEnabled) IconButton(controller::lockVault) { Icon(Icons.Default.Lock, "立即锁定") }
                            if (showNav && activeTab == MobileTab.TOKENS) IconButton({ showImportOverlay = true }) {
                                Icon(Icons.Default.Add, "添加条目")
                            }
                        })
                    },
                    bottomBar = {
                        if (!wide && showNav) NavigationBar {
                            tabs.forEachIndexed { i, tab ->
                                NavigationBarItem(activeTab.ordinal == i, { activeTab = MobileTab.values()[i] },
                                    icon = { Icon(tab.second, null) }, label = { Text(tab.first) })
                            }
                        }
                    }
                ) { inset ->
                    Row(Modifier.padding(inset).imePadding()) {
                        if (wide && showNav) NavigationRail {
                            tabs.forEachIndexed { i, tab ->
                                NavigationRailItem(activeTab.ordinal == i, { activeTab = MobileTab.values()[i] },
                                    icon = { Icon(tab.second, null) }, label = { Text(tab.first) })
                            }
                        }
                        Box(Modifier.weight(1f), contentAlignment = Alignment.TopCenter) {
                          Column(Modifier.widthIn(max = if (showNav && activeTab == MobileTab.TOKENS) 1180.dp else 660.dp).fillMaxSize()) {
                            val message = state.bannerMessage ?: if (state.clockWarning) "设备时间异常，请校正本机时钟后再使用动态口令。" else state.clipboardNotice?.let { "已复制口令，将尝试在 30 秒后清除" }
                            if (message != null) Surface(color = if (state.bannerIsError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer) {
                                Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Text(message, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                                    TextButton({ controller.dismissBanner(); controller.dismissClipboardNotice() }) { Text("知道了") }
                                }
                            }

                        if (showImportOverlay) {
                            MobileImportOverlay(
                                pendingScannedQr = pendingScannedQr,
                                onConsumeScannedQr = onConsumeScannedQr,
                                onLaunchOfflineQrScan = onLaunchOfflineQrScan,
                                onImportSmart = { raw, label ->
                                    if (controller.importKey(raw, label)) {
                                        added()
                                    }
                                },
                                onImportStandardManual = { type, secret, issuer, account, alg, digits, period, counter ->
                                    if (controller.importStandardManual(type, secret, issuer, account, alg, digits, period, counter)) {
                                        added()
                                    }
                                }
                            )
                        } else {
                            when (activeTab) {
                                MobileTab.TOKENS -> MobileTokensTab(
                                    state = state,
                                    onSearch = { controller.setSearchQuery(it) },
                                    onFilterChange = { controller.setTokenFilter(it) },
                                    onCopy = { controller.copyOtpCode(it) },
                                    onIncrementHotp = { controller.incrementHotp(it) },
                                    onDelete = { controller.deleteKey(it) },
                                    onOpenImport = { showImportOverlay = true }
                                )
                                MobileTab.SETTINGS -> MobileSettingsTab(state, controller, onExportBackupBytes, onRequestImportBackupFile, miuix) {
                                    miuix = it
                                    prefs.edit().putBoolean("miuix", it).apply()
                                }
                            }
                        }
                       }
                      }
                    }
                }
            }
        }
    }
}

@Composable
private fun MobileTokensTab(
    state: AppController.ClientUiState,
    onSearch: (String) -> Unit,
    onFilterChange: (TokenFilter) -> Unit,
    onCopy: (AppController.LiveOtpItem) -> Unit,
    onIncrementHotp: (String) -> Unit,
    onDelete: (String) -> Unit,
    onOpenImport: () -> Unit
) {
    var pendingDelete by remember { mutableStateOf<AppController.LiveOtpItem?>(null) }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // 算法分类筛选（明确区分 KOTP 与标准谷歌验证器）
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(
                TokenFilter.ALL to "全部 (${state.items.size})",
                TokenFilter.KOTP_ONLY to "KOTP",
                TokenFilter.STANDARD_ONLY to "标准验证器"
            ).forEach { (filter, title) ->
                FilterChip(
                    selected = state.tokenFilter == filter,
                    onClick = { onFilterChange(filter) },
                    label = { Text(title, fontSize = 12.sp) }
                )
            }
        }

        if (state.items.size > 2 || state.searchQuery.isNotEmpty()) {
            OutlinedTextField(
                value = state.searchQuery,
                onValueChange = onSearch,
                placeholder = { Text("搜索标签、发行方或短指纹...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        if (state.filteredItems.isEmpty()) {
            Column(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Icon(Icons.Default.VpnKey, contentDescription = null, modifier = Modifier.size(48.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(10.dp))
                Text(if (state.items.isEmpty()) "添加第一个验证条目" else "没有匹配的条目", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(6.dp))
                Text("可在 GridLens 选择本机添加，或扫描配对二维码", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(16.dp))
                DkButton("扫码或输入密钥", onOpenImport)
            }
        } else {
            LazyVerticalGrid(GridCells.Adaptive(328.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
                items(state.filteredItems, key = { it.keyId }) { item ->
                    val isHotp = item.kind == TokenEntryKind.STANDARD_HOTP
                    val badgeText = when (item.kind) {
                        TokenEntryKind.KOTP -> "KOTP 离线"
                        TokenEntryKind.STANDARD_TOTP -> "TOTP · ${item.algorithm.uriName}"
                        TokenEntryKind.STANDARD_HOTP -> "HOTP #${item.counter}"
                    }
                    // 取消整卡 clickable：严格仅点击右侧显式“复制”按钮才触发复制，且不再提供原始密钥详情查看
                    DkCard(Modifier.fillMaxWidth()) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(item.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(
                                        text = "[$badgeText] 指纹 ${item.fingerprint}",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Surface(
                                    shape = RoundedCornerShape(99.dp),
                                    color = if (!isHotp && item.remainingSeconds <= 5) MaterialTheme.colorScheme.error.copy(alpha = 0.14f)
                                    else MaterialTheme.colorScheme.surfaceVariant
                                ) {
                                    Text(
                                        text = if (isHotp) "#${item.counter}" else "${item.remainingSeconds}s",
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (!isHotp && item.remainingSeconds <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                                    )
                                }
                            }

                            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(
                                    text = formatMobileOtp(item.code),
                                    fontSize = if (item.code.length > 6) 28.sp else 34.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    letterSpacing = 2.sp,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    if (isHotp) {
                                        IconButton(onClick = { onIncrementHotp(item.keyId) }, modifier = Modifier.size(48.dp)) {
                                            Icon(Icons.Default.Refresh, contentDescription = "生成下一码")
                                        }
                                    }
                                    IconButton(onClick = { onCopy(item) }, modifier = Modifier.size(48.dp)) {
                                        Icon(Icons.Default.ContentCopy, contentDescription = "复制口令")
                                    }
                                    IconButton(onClick = { pendingDelete = item }, modifier = Modifier.size(48.dp)) {
                                        Icon(Icons.Default.DeleteOutline, contentDescription = "删除", tint = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }

                            if (!isHotp) {
                                LinearProgressIndicator(
                                    progress = { item.progress },
                                    modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(99.dp)),
                                    color = if (item.remainingSeconds <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    pendingDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text("删除「${target.label}」？") },
            text = { Text("短指纹：${target.fingerprint}。删除后如无离线备份将无法恢复。") },
            confirmButton = {
                Button(
                    onClick = {
                        onDelete(target.keyId)
                        pendingDelete = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) { Text("确认删除") }
            },
            dismissButton = { OutlinedButton(onClick = { pendingDelete = null }) { Text("取消") } }
        )
    }
}

@Composable
private fun MobileImportOverlay(
    pendingScannedQr: String?,
    onConsumeScannedQr: () -> Unit,
    onLaunchOfflineQrScan: () -> Unit,
    onImportSmart: (String, String?) -> Unit,
    onImportStandardManual: (StandardOtpType, String, String, String, StandardOtpAlgorithm, Int, Int, Long) -> Unit
) {
    var mode by remember { mutableStateOf(0) }
    var keyInput by remember { mutableStateOf("") }
    var labelInput by remember { mutableStateOf("") }

    var stdType by remember { mutableStateOf(StandardOtpType.TOTP) }
    var stdIssuer by remember { mutableStateOf("") }
    var stdAccount by remember { mutableStateOf("") }
    var stdSecret by remember { mutableStateOf("") }
    var stdAlg by remember { mutableStateOf(StandardOtpAlgorithm.SHA1) }
    var stdDigits by remember { mutableStateOf(6) }
    var stdPeriodOrCounter by remember { mutableStateOf("30") }

    val request = remember(pendingScannedQr) {
        pendingScannedQr?.let { com.offotp.client.state.GridLensRequest.parse(it) }
    }
    if (request != null) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(18.dp)) {
            DkCard(Modifier.fillMaxWidth()) {
                Text(request.label, style = MaterialTheme.typography.titleLarge)
                Spacer(Modifier.height(16.dp))
                Text("核对编号", style = MaterialTheme.typography.labelLarge)
                Text(request.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.primary)
            }
            Text("确认编号与 GridLens 相同。添加后，返回 GridLens 输入此条目的 6 位动态口令。")
            DkButton("确认添加", { onImportSmart(request.uri, null) }, Modifier.fillMaxWidth())
        }
        return
    }
    LaunchedEffect(pendingScannedQr) {
        if (!pendingScannedQr.isNullOrBlank()) {
            mode = 0
            keyInput = pendingScannedQr
            onConsumeScannedQr()
        }
    }

    val preview = remember(keyInput) {
        val trimmed = keyInput.trim()
        if (trimmed.isEmpty()) null
        else try {
            when {
                trimmed.startsWith("otpauth-migration://", ignoreCase = true) -> {
                    val list = StandardOtpEngine.parseMigrationUri(trimmed)
                    Triple(true, "谷歌批量迁移码通过 · 含 ${list.size} 个标准账号", null)
                }
                trimmed.startsWith("otpauth://", ignoreCase = true) -> {
                    val acc = StandardOtpEngine.parseOtpAuthUri(trimmed)
                    val (_, fp) = acc.computeIdentity()
                    Triple(true, "标准 ${acc.type.name} 通过 · ${acc.algorithm.uriName}/${acc.digits}位 · 指纹 $fp", acc.displayLabel())
                }
                else -> {
                    val p = KeyPayload.parseInputOrUri(trimmed)
                    val fp = p.payload.fingerprint
                    val sug = p.suggestedLabel
                    p.payload.close()
                    Triple(true, "KOTP 离线密钥通过 · 短指纹 $fp", sug)
                }
            }
        } catch (e: OffOtpException) {
            Triple(false, "${e.errorCode.code}：${e.errorCode.userMessage}", null)
        } catch (e: Exception) {
            Triple(false, e.message ?: "格式无效，请检查 KOTP 密钥或 otpauth:// 载荷", null)
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Button(
            onClick = onLaunchOfflineQrScan,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
        ) {
            Icon(Icons.Default.QrCodeScanner, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("离线扫码导入（KOTP / 谷歌验证器 / 迁移码）")
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = mode == 0, onClick = { mode = 0 }, label = { Text("智能识别 / 粘贴") })
            FilterChip(selected = mode == 1, onClick = { mode = 1 }, label = { Text("手工标准 TOTP/HOTP") })
        }

        if (mode == 0) {
            Text(
                "自动识别 KOTP（48 位密钥 / kotp://v1 / offotp://v1）、标准 otpauth:// 及谷歌批量迁移二维码。导入成功后原始密钥将永久隐藏不可查看。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedTextField(
                value = labelInput,
                onValueChange = { labelInput = it },
                label = { Text("密钥标签（可选）") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = keyInput,
                onValueChange = { keyInput = it },
                label = { Text("KOTP 密钥、kotp://v1、otpauth:// 或迁移 URI") },
                minLines = 3,
                maxLines = 5,
                modifier = Modifier.fillMaxWidth()
            )

            preview?.let { (ok, msg, sug) ->
                Text(
                    text = msg + if (sug != null && labelInput.isBlank()) "（建议标签：$sug）" else "",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = if (ok) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error
                )
            }

            Button(
                onClick = {
                    onImportSmart(keyInput, labelInput.ifBlank { null })
                    keyInput = ""
                    labelInput = ""
                },
                enabled = preview?.first == true,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
            ) {
                Text("确认导入到本地加密金库")
            }
        } else {
            Text(
                "手工录入标准谷歌身份验证器密钥（RFC 6238 TOTP / RFC 4226 HOTP），本地加密保存、导入后不可再查看原密钥。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedTextField(value = stdIssuer, onValueChange = { stdIssuer = it }, label = { Text("服务商（如 GitHub / Google）") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = stdAccount, onValueChange = { stdAccount = it }, label = { Text("账号名（如 alice@example.com）") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = stdSecret, onValueChange = { stdSecret = it }, label = { Text("标准 Base32 密钥（A-Z, 2-7）") }, singleLine = true, modifier = Modifier.fillMaxWidth())

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                FilterChip(selected = stdType == StandardOtpType.TOTP, onClick = { stdType = StandardOtpType.TOTP; stdPeriodOrCounter = "30" }, label = { Text("TOTP") })
                FilterChip(selected = stdType == StandardOtpType.HOTP, onClick = { stdType = StandardOtpType.HOTP; stdPeriodOrCounter = "0" }, label = { Text("HOTP") })
                FilterChip(selected = stdDigits == 6, onClick = { stdDigits = 6 }, label = { Text("6位") })
                FilterChip(selected = stdDigits == 8, onClick = { stdDigits = 8 }, label = { Text("8位") })
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                StandardOtpAlgorithm.entries.forEach { alg ->
                    FilterChip(selected = stdAlg == alg, onClick = { stdAlg = alg }, label = { Text(alg.uriName) })
                }
            }

            OutlinedTextField(
                value = stdPeriodOrCounter,
                onValueChange = { stdPeriodOrCounter = it.filter { ch -> ch.isDigit() } },
                label = { Text(if (stdType == StandardOtpType.TOTP) "刷新步长（秒，默认 30）" else "初始计数（默认 0）") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Button(
                onClick = {
                    val num = stdPeriodOrCounter.toLongOrNull() ?: if (stdType == StandardOtpType.TOTP) 30L else 0L
                    onImportStandardManual(
                        stdType,
                        stdSecret,
                        stdIssuer,
                        stdAccount,
                        stdAlg,
                        stdDigits,
                        if (stdType == StandardOtpType.TOTP) num.toInt().coerceIn(5, 300) else 30,
                        if (stdType == StandardOtpType.HOTP) num.coerceAtLeast(0L) else 0L
                    )
                    stdSecret = ""
                    stdIssuer = ""
                    stdAccount = ""
                },
                enabled = stdSecret.isNotBlank(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
            ) { Text("添加标准验证器") }
        }
    }
}

@Composable
private fun MobileSettingsTab(
    state: AppController.ClientUiState,
    controller: AppController,
    onExportBackupBytes: (ByteArray) -> Unit,
    onRequestImportBackupFile: (String) -> Unit,
    miuix: Boolean,
    changeStyle: (Boolean) -> Unit
) {
    val scope = rememberCoroutineScope()
    var exporting by remember { mutableStateOf(false) }
    var lockPass by remember { mutableStateOf("") }
    var backupPass by remember { mutableStateOf("") }
    var confirmDisableFlagSecure by remember { mutableStateOf(false) }
    var selfTestText by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        DkCard(Modifier.fillMaxWidth()) {
            Text("外观", style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                FilterChip(!miuix, { changeStyle(false) }, label = { Text("Material 3") })
                FilterChip(miuix, { changeStyle(true) }, label = { Text("Miuix") })
            }
            Text("验证码按系统时间生成。遇到验证失败，请检查双方的日期和时间。", style = MaterialTheme.typography.bodySmall)
        }
        // 防截屏与应用锁卡
        Surface(shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.surface, border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("防截屏与本地加密金库", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)

                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("防截屏与防录屏（FLAG_SECURE）", fontWeight = FontWeight.Medium)
                        Text("默认开启；导入页始终强制开启不可关闭", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(
                        checked = state.screenCaptureProtected,
                        onCheckedChange = { wantEnable ->
                            if (wantEnable) controller.setUserScreenCaptureProtection(true)
                            else confirmDisableFlagSecure = true
                        }
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline)

                OutlinedTextField(
                    value = lockPass,
                    onValueChange = { lockPass = it },
                    label = { Text(if (state.appLockEnabled) "修改应用锁口令（≥6位）" else "设置应用锁口令（≥6位）") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            val pass = lockPass
                            scope.launch { if (withContext(Dispatchers.IO) { controller.setAppLockPassphrase(pass) }) lockPass = "" }
                        },
                        enabled = lockPass.length >= 6,
                        modifier = Modifier.weight(1f).heightIn(min = 46.dp)
                    ) { Text(if (state.appLockEnabled) "更新应用锁" else "开启应用锁") }
                    if (state.appLockEnabled) {
                        OutlinedButton(onClick = { controller.disableAppLock() }, modifier = Modifier.heightIn(min = 46.dp)) { Text("关闭") }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline)

                OutlinedTextField(
                    value = backupPass,
                    onValueChange = { backupPass = it },
                    label = { Text("动态码金库 (.kotp) 备份密码（≥6位）") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            exporting = true
                            val pass = backupPass
                            scope.launch {
                                val bytes = withContext(Dispatchers.IO) { controller.exportEncryptedVault(pass) }
                                if (bytes != null) { onExportBackupBytes(bytes); backupPass = "" }
                                exporting = false
                            }
                        },
                        enabled = !exporting && backupPass.length >= 6,
                        modifier = Modifier.weight(1f).heightIn(min = 46.dp)
                    ) { Text("导出加密备份") }
                    OutlinedButton(
                        onClick = {
                            onRequestImportBackupFile(backupPass)
                            backupPass = ""
                        },
                        enabled = backupPass.length >= 6,
                        modifier = Modifier.weight(1f).heightIn(min = 46.dp)
                    ) { Text("导入备份") }
                }
            }
        }

        // 算法自检卡
        Surface(shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.surface, border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("KOTP 与标准 TOTP 本地向量自检", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                OutlinedButton(
                    onClick = {
                        val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
                        val kotpOk = KeyPayload.parse(keyA1).use { p ->
                            OffOtpEngine.generate(p, 0L).code == "394840" &&
                                OffOtpEngine.generate(p, 1797936240L).code == "007476" &&
                                OffOtpEngine.generate(p, 1797936000L).code == "613498"
                        }
                        val stdOk = StandardOtpEngine.generateHotp(
                            "12345678901234567890".toByteArray(), 0L, StandardOtpAlgorithm.SHA1, 6
                        ) == "755224"
                        selfTestText = if (kotpOk && stdOk) "✓ KOTP（含 007476 双前导零）与 RFC 6238/4226 向量均通过" else "✕ 自检异常"
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                ) { Text("运行离线向量自检") }
                selfTestText?.let { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
            }
        }

        // 版本信息卡
        Surface(shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.surface, border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("当前版本", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    text = "KOTP Android v${BuildConfig.VERSION_NAME} (Build ${BuildConfig.VERSION_CODE})",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }

    if (confirmDisableFlagSecure) {
        AlertDialog(
            onDismissRequest = { confirmDisableFlagSecure = false },
            title = { Text("确认关闭主界面防截屏保护？") },
            text = { Text("关闭后主界面的动态口令可能被截屏、录屏或出现在后台最近任务缩略图中。注意：导入密钥页仍会强制开启防截屏。") },
            confirmButton = {
                Button(onClick = {
                    controller.setUserScreenCaptureProtection(false)
                    confirmDisableFlagSecure = false
                }) { Text("了解风险并关闭") }
            },
            dismissButton = { OutlinedButton(onClick = { confirmDisableFlagSecure = false }) { Text("保持开启") } }
        )
    }
}

@Composable
private fun MobileLockScreen(banner: String?, onDismissBanner: () -> Unit, onUnlock: (String) -> Unit) {
    var pass by remember { mutableStateOf("") }
    Column(
        modifier = Modifier.fillMaxSize().padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(48.dp))
        Spacer(Modifier.height(12.dp))
        Text("本地加密金库已锁定", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(16.dp))
        OutlinedTextField(
            value = pass,
            onValueChange = { pass = it },
            label = { Text("输入应用锁口令") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        banner?.let {
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, modifier = Modifier.weight(1f))
                TextButton(onClick = onDismissBanner) { Text("好") }
            }
        }
        Spacer(Modifier.height(16.dp))
        Button(
            onClick = { onUnlock(pass) },
            enabled = pass.isNotEmpty(),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
        ) { Text("解锁") }
    }
}
