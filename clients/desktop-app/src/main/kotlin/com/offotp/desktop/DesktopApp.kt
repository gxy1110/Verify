package com.offotp.desktop

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import com.offotp.core.KeyPayload
import com.offotp.core.OffOtpEngine
import com.offotp.core.OffOtpException
import com.offotp.core.StandardOtpAlgorithm
import com.offotp.core.StandardOtpEngine
import com.offotp.core.StandardOtpType
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import java.nio.file.Files
import java.time.Instant
import kotlinx.coroutines.*

enum class DesktopPane {
    TOKEN_DETAIL,
    IMPORT_OVERLAY,
    SETTINGS_AND_CLOCK
}

@Composable
fun DesktopApp(
    controller: AppController,
    bridge: DesktopPlatformBridge
) {
    val state by controller.state.collectAsState()
    var darkTheme by remember { mutableStateOf(false) }
    var activePane by remember { mutableStateOf(DesktopPane.TOKEN_DETAIL) }

    OffOtpDesktopTheme(darkTheme = darkTheme) {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            if (state.locked) {
                DesktopLockScreen(
                    banner = state.bannerMessage,
                    onDismissBanner = { controller.dismissBanner() },
                    onUnlock = { controller.unlock(it) }
                )
            } else {
                var offer by remember { mutableStateOf<com.offotp.client.state.GridLensRequest?>(null) }
            LaunchedEffect(Unit) {
                while (true) {
                    if (offer == null) offer = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { receiveOffer() }
                    kotlinx.coroutines.delay(900)
                }
            }
            offer?.let { request ->
                AlertDialog(onDismissRequest = { offer = null }, title = { Text("添加本机 GridLens？") },
                    text = { Text("${request.label}\n核对编号  ${request.fingerprint}\n请与 GridLens 显示的编号核对，添加后返回输入 6 位码。") },
                    confirmButton = { Button(onClick = {
                        if (controller.importKey(request.uri, null)) {
                            controller.setTokenFilter(com.offotp.client.state.TokenFilter.ALL)
                            controller.setSearchQuery("")
                            activePane = DesktopPane.TOKEN_DETAIL
                        }
                        offer = null
                    }) { Text("确认添加") } },
                    dismissButton = { TextButton(onClick = { offer = null }) { Text("取消") } })
            }
            Column(modifier = Modifier.fillMaxSize()) {
                    DesktopTopBar(
                        state = state,
                        activePane = activePane,
                        darkTheme = darkTheme,
                        onToggleDark = { darkTheme = !darkTheme },
                        onOpenImport = { activePane = DesktopPane.IMPORT_OVERLAY },
                        onLock = { controller.lockVault() },
                        onOpenSettings = {
                            activePane = if (activePane == DesktopPane.SETTINGS_AND_CLOCK) DesktopPane.TOKEN_DETAIL
                            else DesktopPane.SETTINGS_AND_CLOCK
                        }
                    )

                    // 复制提示横幅（3 秒自动消失，也可点“好”立即关闭；后台 30s 自动清空剪贴板照常运行）
                    state.clipboardNotice?.let { notice ->
                        Surface(
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "已复制「${notice.label}」（已排除系统剪贴板历史，30 秒后后台自动清空）",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = { controller.dismissClipboardNotice() }) {
                                    Text("好")
                                }
                            }
                        }
                    }

                    // 通用消息反馈横幅（3 秒自动消失，也可点“好”关闭）
                    state.bannerMessage?.let { msg ->
                        Surface(
                            color = if (state.bannerIsError) MaterialTheme.colorScheme.error.copy(alpha = 0.12f)
                            else MaterialTheme.colorScheme.secondary.copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = msg,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (state.bannerIsError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = { controller.dismissBanner() }) { Text("好") }
                            }
                        }
                    }

                    // PC 宽屏双栏主从工作台
                    Row(modifier = Modifier.fillMaxSize()) {
                        DesktopSidebar(
                            state = state,
                            activePane = activePane,
                            onSearchChange = { controller.setSearchQuery(it) },
                            onFilterChange = { controller.setTokenFilter(it) },
                            onSelectKey = {
                                controller.selectKey(it)
                                activePane = DesktopPane.TOKEN_DETAIL
                            }
                        )

                        VerticalDivider(color = MaterialTheme.colorScheme.outline)

                        Box(modifier = Modifier.weight(1f).fillMaxHeight().padding(24.dp)) {
                            when (activePane) {
                                DesktopPane.TOKEN_DETAIL -> {
                                    val selected = state.items.firstOrNull { it.keyId == state.selectedKeyId }
                                    if (selected == null) {
                                        DesktopEmptyState(onImportClick = { activePane = DesktopPane.IMPORT_OVERLAY })
                                    } else {
                                        DesktopTokenDetailPane(
                                            item = selected,
                                            state = state,
                                            onCopy = { controller.copyOtpCode(selected) },
                                            onIncrementHotp = { controller.incrementHotp(selected.keyId) },
                                            onRename = { controller.renameKey(selected.keyId, it) },
                                            onDelete = { controller.deleteKey(selected.keyId) }
                                        )
                                    }
                                }

                                DesktopPane.IMPORT_OVERLAY -> {
                                    DesktopImportPane(
                                        bridge = bridge,
                                        onImportSmart = { raw, label ->
                                            if (controller.importKey(raw, label)) {
                                                activePane = DesktopPane.TOKEN_DETAIL
                                            }
                                        },
                                        onImportStandardManual = { type, secret, issuer, account, alg, digits, period, counter ->
                                            if (controller.importStandardManual(type, secret, issuer, account, alg, digits, period, counter)) {
                                                activePane = DesktopPane.TOKEN_DETAIL
                                            }
                                        },
                                        onBack = { activePane = DesktopPane.TOKEN_DETAIL }
                                    )
                                }

                                DesktopPane.SETTINGS_AND_CLOCK -> {
                                    DesktopSettingsPane(
                                        state = state,
                                        controller = controller,
                                        onBack = { activePane = DesktopPane.TOKEN_DETAIL }
                                    )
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
private fun DesktopTopBar(
    state: AppController.ClientUiState,
    activePane: DesktopPane,
    darkTheme: Boolean,
    onToggleDark: () -> Unit,
    onOpenImport: () -> Unit,
    onLock: () -> Unit,
    onOpenSettings: () -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(Icons.Default.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Column {
                    Text("KOTP 动态口令与谷歌身份验证器", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(
                    text = if (state.clockWarning) "设备时间异常，请校正系统时钟" else "本机时钟 · 离线运行", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onOpenImport) {
                    Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("导入")
                }


                OutlinedButton(onClick = onOpenSettings) {
                    Icon(
                        if (activePane == DesktopPane.SETTINGS_AND_CLOCK) Icons.Default.VpnKey else Icons.Default.Settings,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(if (activePane == DesktopPane.SETTINGS_AND_CLOCK) "返回口令" else "安全设置")
                }

                if (state.appLockEnabled) {
                    OutlinedButton(onClick = onLock) {
                        Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("锁定")
                    }
                }
                IconButton(onClick = onToggleDark) {
                    Icon(if (darkTheme) Icons.Default.LightMode else Icons.Default.DarkMode, contentDescription = "切换深浅主题")
                }
            }
        }
    }
}

@Composable
private fun DesktopSidebar(
    state: AppController.ClientUiState,
    activePane: DesktopPane,
    onSearchChange: (String) -> Unit,
    onFilterChange: (TokenFilter) -> Unit,
    onSelectKey: (String) -> Unit
) {
    Column(
        modifier = Modifier.width(310.dp).fillMaxHeight().background(MaterialTheme.colorScheme.surface).padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        OutlinedTextField(
            value = state.searchQuery,
            onValueChange = onSearchChange,
            placeholder = { Text("搜索标签、发行方或指纹...") },
            leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        // 算法分类筛选胶囊
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
            listOf(
                TokenFilter.ALL to "全部",
                TokenFilter.KOTP_ONLY to "KOTP",
                TokenFilter.STANDARD_ONLY to "标准验证器"
            ).forEach { (filter, title) ->
                FilterChip(
                    selected = state.tokenFilter == filter,
                    onClick = { onFilterChange(filter) },
                    label = { Text(title, fontSize = 12.sp, maxLines = 1, softWrap = false) }
                )
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outline)

        Text(
            text = "本地口令 (${state.filteredItems.size})",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(state.filteredItems, key = { it.keyId }) { item ->
                val isSelected = activePane == DesktopPane.TOKEN_DETAIL && state.selectedKeyId == item.keyId
                val kindTag = when (item.kind) {
                    TokenEntryKind.KOTP -> "KOTP"
                    TokenEntryKind.STANDARD_TOTP -> "TOTP"
                    TokenEntryKind.STANDARD_HOTP -> "HOTP"
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (isSelected) MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.surface,
                    border = BorderStroke(
                        width = if (isSelected) 1.5.dp else 1.dp,
                        color = if (isSelected) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.outline
                    ),
                    // 仅切换选中展示，绝不直接触发复制
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable { onSelectKey(item.keyId) }
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(item.label, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                text = "[$kindTag] 指纹 ${item.fingerprint}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = formatOtpDigits(item.code),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }
        }
    }
}

private fun formatOtpDigits(code: String): String = when (code.length) {
    6 -> "${code.substring(0, 3)} ${code.substring(3)}"
    8 -> "${code.substring(0, 4)} ${code.substring(4)}"
    else -> code
}

@Composable
private fun DesktopTokenDetailPane(
    item: AppController.LiveOtpItem,
    state: AppController.ClientUiState,
    onCopy: () -> Unit,
    onIncrementHotp: () -> Unit,
    onRename: (String) -> Unit,
    onDelete: () -> Unit
) {
    var showDeleteConfirm by remember(item.keyId) { mutableStateOf(false) }
    var showRenameDialog by remember(item.keyId) { mutableStateOf(false) }

    val isHotp = item.kind == TokenEntryKind.STANDARD_HOTP
    val metaLine = when (item.kind) {
        TokenEntryKind.KOTP -> "KOTP 离线算法 · 短指纹 ${item.fingerprint} · 发行方标签 ${item.issuerTagHex}"
        TokenEntryKind.STANDARD_TOTP -> "谷歌验证器 TOTP · ${item.algorithm.uriName} · ${item.digits} 位 · ${item.periodSec}s · 指纹 ${item.fingerprint}"
        TokenEntryKind.STANDARD_HOTP -> "谷歌验证器 HOTP · ${item.algorithm.uriName} · ${item.digits} 位 · 计数 #${item.counter} · 指纹 ${item.fingerprint}"
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 核心动态口令展示卡（已按安全要求彻底移除原始密钥详情查看，且仅点击“复制口令”按钮才复制）
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(item.label, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = metaLine,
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
                            text = if (isHotp) "计数 #${item.counter}" else "剩余 ${item.remainingSeconds} 秒",
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = if (!isHotp && item.remainingSeconds <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                        )
                    }
                }

                // 大字号等宽分组动态口令
                Text(
                    text = formatOtpDigits(item.code),
                    fontSize = 52.sp,
                    lineHeight = 58.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 4.sp,
                    color = MaterialTheme.colorScheme.primary
                )

                if (!isHotp) {
                    LinearProgressIndicator(
                        progress = { item.progress },
                        modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(99.dp)),
                        color = if (item.remainingSeconds <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary
                    )
                }

                @OptIn(ExperimentalLayoutApi::class)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(onClick = onCopy) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("复制口令", maxLines = 1, softWrap = false)
                    }
                    if (isHotp) {
                        OutlinedButton(onClick = onIncrementHotp) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("生成下一码 (+1)", maxLines = 1, softWrap = false)
                        }
                    }
                    OutlinedButton(onClick = { showRenameDialog = true }) {
                        Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("重命名", maxLines = 1, softWrap = false)
                    }
                    OutlinedButton(
                        onClick = { showDeleteConfirm = true },
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                    ) {
                        Icon(Icons.Default.Delete, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("删除", maxLines = 1, softWrap = false)
                    }
                }
            }
        }

        // 元数据与时钟状态摘要卡（仅展示公开脱敏信息，永不显示原始密钥）
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
            InfoCard(
                title = if (isHotp) "当前计数 (Counter)" else "当前时间片 (Counter)",
                value = item.counter.toString(),
                subtitle = "UTC: ${Instant.ofEpochSecond(state.effectiveUtcSec)}",
                modifier = Modifier.weight(1f)
            )
            InfoCard(
                title = "密钥唯一 ID (脱敏摘要)",
                value = item.keyId.take(16) + "...",
                subtitle = "原始导入密钥只写不读，已永久隐藏不可查看",
                modifier = Modifier.weight(1f)
            )
        }
    }

    if (showRenameDialog) {
        var text by remember { mutableStateOf(item.label) }
        AlertDialog(
            onDismissRequest = { showRenameDialog = false },
            title = { Text("修改密钥标签") },
            text = {
                OutlinedTextField(value = text, onValueChange = { text = it }, singleLine = true, label = { Text("新标签名称") })
            },
            confirmButton = {
                Button(onClick = {
                    onRename(text)
                    showRenameDialog = false
                }) { Text("保存") }
            },
            dismissButton = { OutlinedButton(onClick = { showRenameDialog = false }) { Text("取消") } }
        )
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("确认删除密钥「${item.label}」？") },
            text = { Text("短指纹：${item.fingerprint}。删除后如无离线纸质或加密备份将无法恢复。") },
            confirmButton = {
                Button(
                    onClick = {
                        onDelete()
                        showDeleteConfirm = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) { Text("永久删除") }
            },
            dismissButton = { OutlinedButton(onClick = { showDeleteConfirm = false }) { Text("取消") } }
        )
    }
}

@Composable
private fun InfoCard(title: String, value: String, subtitle: String, modifier: Modifier = Modifier) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun DesktopEmptyState(onImportClick: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(Icons.Default.VpnKey, contentDescription = null, modifier = Modifier.size(48.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(12.dp))
        Text("尚未导入任何动态口令密钥", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(6.dp))
        Text("点击右上角「导入」按钮添加 KOTP 离线密钥或谷歌身份验证器密钥", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(16.dp))
        Button(onClick = onImportClick) { Text("立即导入第一枚密钥") }
    }
}

@Composable
private fun DesktopImportPane(
    bridge: DesktopPlatformBridge,
    onImportSmart: (String, String?) -> Unit,
    onImportStandardManual: (StandardOtpType, String, String, String, StandardOtpAlgorithm, Int, Int, Long) -> Unit,
    onBack: () -> Unit
) {
    var mode by remember { mutableStateOf(0) }
    var keyInput by remember { mutableStateOf("") }
    var labelInput by remember { mutableStateOf("") }
    var imageError by remember { mutableStateOf<String?>(null) }

    var stdType by remember { mutableStateOf(StandardOtpType.TOTP) }
    var stdIssuer by remember { mutableStateOf("") }
    var stdAccount by remember { mutableStateOf("") }
    var stdSecret by remember { mutableStateOf("") }
    var stdAlg by remember { mutableStateOf(StandardOtpAlgorithm.SHA1) }
    var stdDigits by remember { mutableStateOf(6) }
    var stdPeriodOrCounter by remember { mutableStateOf("30") }

    val previewStatus = remember(keyInput) {
        val trimmed = keyInput.trim()
        if (trimmed.isEmpty()) null
        else try {
            when {
                trimmed.startsWith("otpauth-migration://", ignoreCase = true) -> {
                    val list = StandardOtpEngine.parseMigrationUri(trimmed)
                    Triple(true, "谷歌批量迁移码通过 · 识别到 ${list.size} 个标准账号（导入时自动去重）", null)
                }
                trimmed.startsWith("otpauth://", ignoreCase = true) -> {
                    val acc = StandardOtpEngine.parseOtpAuthUri(trimmed)
                    val (_, fp) = acc.computeIdentity()
                    Triple(true, "标准 ${acc.type.name} 校验通过 · ${acc.algorithm.uriName}/${acc.digits}位 · 指纹 $fp", acc.displayLabel())
                }
                else -> {
                    val parsed = KeyPayload.parseInputOrUri(trimmed)
                    val fp = parsed.payload.fingerprint
                    val tag = parsed.payload.issuerTagHex()
                    val sug = parsed.suggestedLabel
                    parsed.payload.close()
                    Triple(true, "KOTP 离线密钥通过 · 短指纹 $fp · 发行方 $tag", sug)
                }
            }
        } catch (e: OffOtpException) {
            Triple(false, "${e.errorCode.code}：${e.errorCode.userMessage}", null)
        } catch (e: Exception) {
            Triple(false, e.message ?: "格式无效，请检查 KOTP 密钥或 otpauth:// 载荷", null)
        }
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState())
    ) {
        Column(modifier = Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回口令")
                }
                Text("离线导入密钥（导入后原始密钥将永久隐藏不可查看）", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = mode == 0, onClick = { mode = 0 }, label = { Text("智能导入 / 二维码图片") })
                FilterChip(selected = mode == 1, onClick = { mode = 1 }, label = { Text("手工添加标准 TOTP / HOTP") })
            }

            if (mode == 0) {
                Text(
                    "自动识别 KOTP（48 位密钥 / offotp://v1 / kotp://v1）、标准谷歌验证器（otpauth://totp|hotp）及谷歌批量迁移码（otpauth-migration://offline），全程零联网。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = labelInput,
                    onValueChange = { labelInput = it },
                    label = { Text("自定义标签（可选，批量迁移时自动采用原账号名）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = keyInput,
                    onValueChange = {
                        keyInput = it
                        imageError = null
                    },
                    label = { Text("粘贴 KOTP 密钥、kotp://v1、otpauth:// 或 otpauth-migration://") },
                    minLines = 3,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth()
                )

                previewStatus?.let { (ok, msg, suggestedLabel) ->
                    Text(
                        text = msg + if (suggestedLabel != null && labelInput.isBlank()) "（建议标签：$suggestedLabel）" else "",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = if (ok) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error
                    )
                }
                imageError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = { onImportSmart(keyInput, labelInput.ifBlank { null }) },
                        enabled = previewStatus?.first == true
                    ) {
                        Text("确认离线导入")
                    }
                    OutlinedButton(onClick = {
                        val file = pickFile(save = false, title = "选择本地二维码图片（离线解析）")
                        if (file != null) {
                            val decoded = bridge.decodeQrFromImageFile(file)
                            if (decoded != null) {
                                keyInput = decoded
                                imageError = null
                            } else {
                                imageError = "未能从该图片识别出有效二维码"
                            }
                        }
                    }) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("从本地图片识别二维码")
                    }
                    TextButton(onClick = onBack) { Text("返回") }
                }
            } else {
                Text(
                    "兼容 Google Authenticator 标准 RFC 6238 (TOTP) 与 RFC 4226 (HOTP)，密钥存于本地加密金库且永不上传。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(value = stdIssuer, onValueChange = { stdIssuer = it }, label = { Text("服务商 / 发行方（如 GitHub）") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = stdAccount, onValueChange = { stdAccount = it }, label = { Text("账号名（如 alice@example.com）") }, singleLine = true, modifier = Modifier.weight(1f))
                }

                OutlinedTextField(
                    value = stdSecret,
                    onValueChange = { stdSecret = it },
                    label = { Text("标准 Base32 密钥（A-Z, 2-7，自动忽略空格与横线）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("类型：", style = MaterialTheme.typography.labelMedium)
                    FilterChip(selected = stdType == StandardOtpType.TOTP, onClick = { stdType = StandardOtpType.TOTP; stdPeriodOrCounter = "30" }, label = { Text("TOTP (时间)") })
                    FilterChip(selected = stdType == StandardOtpType.HOTP, onClick = { stdType = StandardOtpType.HOTP; stdPeriodOrCounter = "0" }, label = { Text("HOTP (计数)") })
                    Spacer(Modifier.width(12.dp))
                    Text("位数：", style = MaterialTheme.typography.labelMedium)
                    FilterChip(selected = stdDigits == 6, onClick = { stdDigits = 6 }, label = { Text("6 位") })
                    FilterChip(selected = stdDigits == 8, onClick = { stdDigits = 8 }, label = { Text("8 位") })
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("摘要：", style = MaterialTheme.typography.labelMedium)
                    StandardOtpAlgorithm.entries.forEach { alg ->
                        FilterChip(selected = stdAlg == alg, onClick = { stdAlg = alg }, label = { Text(alg.uriName) })
                    }
                    Spacer(Modifier.width(12.dp))
                    OutlinedTextField(
                        value = stdPeriodOrCounter,
                        onValueChange = { stdPeriodOrCounter = it.filter { ch -> ch.isDigit() } },
                        label = { Text(if (stdType == StandardOtpType.TOTP) "步长(秒)" else "初始计数") },
                        singleLine = true,
                        modifier = Modifier.width(130.dp)
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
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
                        },
                        enabled = stdSecret.isNotBlank()
                    ) { Text("添加标准验证器") }
                    TextButton(onClick = onBack) { Text("返回") }
                }
            }
        }
    }
}

@Composable
private fun DesktopSettingsPane(
    state: AppController.ClientUiState,
    controller: AppController,
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var backupPass by remember { mutableStateOf("") }
    var processing by remember { mutableStateOf(false) }
    fun backup(file: File, export: Boolean) {
        if (processing) return
        val pass = backupPass
        processing = true
        scope.launch {
            try {
                val success = withContext(Dispatchers.IO) {
                    if (export) {
                        val bytes = controller.exportEncryptedVault(pass) ?: return@withContext false
                        Files.write(file.toPath(), bytes)
                        true
                    } else controller.importEncryptedVault(Files.readAllBytes(file.toPath()), pass)
                }
                if (success) backupPass = ""
            } catch (_: java.io.IOException) {
                controller.fileFailure()
            } finally { processing = false }
        }
    }
    var newLockPass by remember { mutableStateOf("") }
    var selfTestMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回口令")
            }
            Text("安全与备份", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        }

        // 2. 应用锁与加密备份
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("应用锁与本地金库加密备份", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = newLockPass,
                        onValueChange = { newLockPass = it },
                        label = { Text(if (state.appLockEnabled) "修改应用锁口令（≥6位）" else "设置应用锁口令（≥6位）") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = {
                            if (controller.setAppLockPassphrase(newLockPass)) newLockPass = ""
                        },
                        enabled = newLockPass.length >= 6
                    ) { Text(if (state.appLockEnabled) "更新口令" else "开启应用锁") }
                    if (state.appLockEnabled) {
                        OutlinedButton(onClick = { controller.disableAppLock() }) { Text("关闭锁") }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline)

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = backupPass,
                        onValueChange = { backupPass = it },
                        label = { Text("加密备份导出/导入密码（≥6位）") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = {
                            pickFile(save = true, title = "保存加密金库备份 (.kotp)")?.let { backup(it, true) }
                        },
                        enabled = !processing && backupPass.length >= 6
                    ) { Text("导出加密备份") }
                    OutlinedButton(
                        onClick = {
                            pickFile(save = false, title = "选择加密金库备份 (.kotp)")?.let { backup(it, false) }
                        },
                        enabled = !processing && backupPass.length >= 6
                    ) { Text("导入备份") }
                }
            }
        }

        // 3. 离线密码学自检
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("跨平台算法向量自检", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                OutlinedButton(onClick = {
                    val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
                    val ok = KeyPayload.parse(keyA1).use { p ->
                        OffOtpEngine.generate(p, 0L).code == "394840" &&
                            OffOtpEngine.generate(p, 1797936240L).code == "007476" &&
                            OffOtpEngine.generate(p, 1797936000L).code == "613498"
                    }
                    selfTestMsg = if (ok) "自检通过：KOTP 向量（含双前导零 007476）100% 一致" else "自检失败"
                }) { Text("运行离线算法自检") }
                selfTestMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
            }
        }

        // 4. 当前版本信息
        val desktopVer = remember {
            DesktopPlatformBridge::class.java.getResourceAsStream("/app-version.txt")
                ?.bufferedReader(Charsets.UTF_8)?.use { it.readText().trim() }
                ?.takeIf { it.isNotEmpty() } ?: "1.1.1"
        }
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("当前桌面端版本", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("KOTP Desktop v$desktopVer", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
private fun DesktopLockScreen(banner: String?, onDismissBanner: () -> Unit, onUnlock: (String) -> Unit) {
    var pass by remember { mutableStateOf("") }
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.width(380.dp)
        ) {
            Column(modifier = Modifier.padding(28.dp), verticalArrangement = Arrangement.spacedBy(14.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(40.dp))
                Text("KOTP 本地加密金库已锁定", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("输入应用锁口令") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                banner?.let {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, modifier = Modifier.weight(1f))
                        TextButton(onClick = onDismissBanner) { Text("好") }
                    }
                }
                Button(
                    onClick = { onUnlock(pass) },
                    enabled = pass.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("解锁金库") }
            }
        }
    }
}

private fun pickFile(save: Boolean, title: String): File? {
    val dialog = FileDialog(null as Frame?, title, if (save) FileDialog.SAVE else FileDialog.LOAD)
    dialog.isVisible = true
    val dir = dialog.directory ?: return null
    val file = dialog.file ?: return null
    return File(dir, file)
}
