package com.offotp.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Pin
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.offotp.client.state.AppController
import com.offotp.client.state.PairingKind
import com.offotp.client.state.PairingRequest
import com.offotp.client.state.TokenFilter
import com.offotp.client.vault.TokenEntryKind
import com.offotp.core.KeyPayload
import com.offotp.core.OffOtpException
import com.offotp.core.StandardOtpAlgorithm
import com.offotp.core.StandardOtpEngine
import com.offotp.core.StandardOtpType
import dev.daji.designkit.core.theme.DkTheme
import dev.daji.designkit.core.theme.DkUiMode
import dev.daji.designkit.core.theme.LocalDkUiMode
import dev.daji.designkit.ui.DkArrowRow
import dev.daji.designkit.ui.DkBottomBar
import dev.daji.designkit.ui.DkBottomSheet
import dev.daji.designkit.ui.DkButton
import dev.daji.designkit.ui.DkButtonVariant
import dev.daji.designkit.ui.DkCard
import dev.daji.designkit.ui.DkChipGroup
import dev.daji.designkit.ui.DkChromeState
import dev.daji.designkit.ui.DkDialog
import dev.daji.designkit.ui.DkDivider
import dev.daji.designkit.ui.DkEmptyState
import dev.daji.designkit.ui.DkExpandableCard
import dev.daji.designkit.ui.DkGroupItem
import dev.daji.designkit.ui.DkIcon
import dev.daji.designkit.ui.DkIconButton
import dev.daji.designkit.ui.DkIcons
import dev.daji.designkit.ui.DkLayout
import dev.daji.designkit.ui.DkMenu
import dev.daji.designkit.ui.DkNavItem
import dev.daji.designkit.ui.DkNavigationRail
import dev.daji.designkit.ui.DkNumberField
import dev.daji.designkit.ui.DkPasswordField
import dev.daji.designkit.ui.DkRadius
import dev.daji.designkit.ui.DkRow
import dev.daji.designkit.ui.DkScreen
import dev.daji.designkit.ui.DkSearchBar
import dev.daji.designkit.ui.DkSection
import dev.daji.designkit.ui.DkSegmented
import dev.daji.designkit.ui.DkSnackbar
import dev.daji.designkit.ui.DkSpacing
import dev.daji.designkit.ui.DkStatusTag
import dev.daji.designkit.ui.DkSwitchRow
import dev.daji.designkit.ui.DkText
import dev.daji.designkit.ui.DkTextArea
import dev.daji.designkit.ui.DkTextField
import dev.daji.designkit.ui.DkTextStyle
import dev.daji.designkit.ui.DkWarningCard
import dev.daji.designkit.ui.LocalDkBackdrop
import dev.daji.designkit.ui.LocalDkBottomBarVisible
import dev.daji.designkit.ui.dkColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import top.yukonga.miuix.kmp.blur.layerBackdrop
import top.yukonga.miuix.kmp.blur.rememberLayerBackdrop
import top.yukonga.miuix.kmp.material.isRuntimeShaderSupported

internal fun formatMobileOtp(code: String): String = when (code.length) {
    6 -> "${code.substring(0, 3)} ${code.substring(3)}"
    8 -> "${code.substring(0, 4)} ${code.substring(4)}"
    else -> code
}

private enum class BackupSheetMode { EXPORT, IMPORT }

@Composable
fun MobileApp(
    controller: AppController,
    pendingPairing: PairingRequest?,
    pendingRawScan: String?,
    onConsumePairing: () -> Unit,
    onConsumeRawScan: () -> Unit,
    onLaunchOfflineQrScan: () -> Unit,
    onExportBackupBytes: (ByteArray) -> Unit,
    onRequestImportBackupFile: (String) -> Unit,
) {
    val state by controller.state.collectAsState()
    val context = LocalContext.current
    val uiScope = rememberCoroutineScope()

    var appearance by remember { mutableStateOf(AppearancePreferences.load(context)) }
    var showAddScreen by rememberSaveable { mutableStateOf(false) }
    var activeTabIndex by rememberSaveable { mutableIntStateOf(0) }

    val tokensListState = rememberLazyListState()
    val settingsListState = rememberLazyListState()
    val tokensChrome = remember { DkChromeState() }
    val settingsChrome = remember { DkChromeState() }

    val updateAppearance: (AppearanceState) -> Unit = { next ->
        appearance = next
        AppearancePreferences.save(context, next)
    }

    LaunchedEffect(pendingRawScan) {
        if (!pendingRawScan.isNullOrBlank()) {
            showAddScreen = true
        }
    }

    val showingSecondaryRoute = pendingPairing != null || showAddScreen
    LaunchedEffect(showingSecondaryRoute) {
        controller.setHighSensitivityPageActive(showingSecondaryRoute)
    }

    val closeSecondary: () -> Unit = {
        showAddScreen = false
        onConsumePairing()
        onConsumeRawScan()
    }
    BackHandler(enabled = !state.locked && showingSecondaryRoute) { closeSecondary() }

    fun finishAddAndReturnHome() {
        controller.setTokenFilter(TokenFilter.ALL)
        controller.setSearchQuery("")
        showAddScreen = false
        activeTabIndex = 0
        onConsumePairing()
        onConsumeRawScan()
    }

    DkTheme(uiMode = appearance.uiMode, config = appearance.toThemeConfig()) {
        if (state.locked) {
            LockScreen(
                banner = state.bannerMessage,
                onDismissBanner = controller::dismissBanner,
                onUnlock = { pass ->
                    withContext(Dispatchers.IO) { controller.unlock(pass) }
                },
            )
            return@DkTheme
        }

        if (pendingPairing != null) {
            ConfirmPairingScreen(
                request = pendingPairing,
                bannerMessage = state.bannerMessage,
                onDismissBanner = controller::dismissBanner,
                onConfirm = { customLabel ->
                    val labelOverride = if (pendingPairing.kind == PairingKind.MIGRATION) null
                    else customLabel.trim().ifBlank { null }
                    if (controller.importKey(pendingPairing.uri, labelOverride)) {
                        finishAddAndReturnHome()
                    }
                },
                onBack = closeSecondary,
            )
            return@DkTheme
        }

        if (showAddScreen) {
            AddTokenScreen(
                initialRawInput = pendingRawScan,
                onConsumeInitialRaw = onConsumeRawScan,
                bannerMessage = state.bannerMessage,
                onDismissBanner = controller::dismissBanner,
                onLaunchScan = onLaunchOfflineQrScan,
                onImportSmart = { raw, label ->
                    if (controller.importKey(raw, label)) {
                        finishAddAndReturnHome()
                    }
                },
                onImportManual = { type, secret, name, alg, digits, period, counter ->
                    if (controller.importStandardManual(type, secret, name, "", alg, digits, period, counter)) {
                        finishAddAndReturnHome()
                    }
                },
                onBack = closeSecondary,
            )
            return@DkTheme
        }

        val windowWidthDp = with(LocalDensity.current) {
            LocalWindowInfo.current.containerSize.width.toDp()
        }
        val wide = windowWidthDp >= DkLayout.railBreakpoint
        val navItems = remember {
            listOf(
                DkNavItem("口令", Icons.Default.Pin),
                DkNavItem("设置", DkIcons.settings),
            )
        }

        if (wide) {
            Row(Modifier.fillMaxSize().background(dkColors().background)) {
                DkNavigationRail(
                    items = navItems,
                    selectedIndex = activeTabIndex,
                    onSelect = { activeTabIndex = it },
                )
                Box(Modifier.weight(1f).fillMaxSize()) {
                    if (activeTabIndex == 0) {
                        TokensScreen(
                            state = state,
                            listState = tokensListState,
                            chromeState = null,
                            onSearch = controller::setSearchQuery,
                            onCopy = controller::copyOtpCode,
                            onIncrementHotp = controller::incrementHotp,
                            onRename = controller::renameKey,
                            onDelete = controller::deleteKey,
                            onLock = controller::lockVault,
                            onDismissNotice = {
                                controller.dismissBanner()
                                controller.dismissClipboardNotice()
                            },
                            onOpenAdd = { showAddScreen = true },
                            onLaunchScan = onLaunchOfflineQrScan,
                        )
                    } else {
                        SettingsScreen(
                            state = state,
                            appearance = appearance,
                            onAppearanceChange = updateAppearance,
                            controller = controller,
                            listState = settingsListState,
                            chromeState = null,
                            onExportBackupBytes = onExportBackupBytes,
                            onRequestImportBackupFile = onRequestImportBackupFile,
                        )
                    }
                }
            }
        } else {
            val pagerState = rememberPagerState(initialPage = activeTabIndex) { navItems.size }
            LaunchedEffect(pagerState.settledPage) {
                activeTabIndex = pagerState.settledPage
                tokensChrome.bottomBarVisible = true
                settingsChrome.bottomBarVisible = true
            }

            val backdrop = if (appearance.glassBottomBar && isRuntimeShaderSupported()) {
                rememberLayerBackdrop()
            } else {
                null
            }
            val activeChrome = if (pagerState.currentPage == 0) tokensChrome else settingsChrome

            Box(Modifier.fillMaxSize().background(dkColors().background)) {
                Box(
                    Modifier
                        .fillMaxSize()
                        .then(if (backdrop != null) Modifier.layerBackdrop(backdrop) else Modifier),
                ) {
                    HorizontalPager(
                        state = pagerState,
                        modifier = Modifier.fillMaxSize(),
                    ) { page ->
                        when (page) {
                            0 -> TokensScreen(
                                state = state,
                                listState = tokensListState,
                                chromeState = tokensChrome,
                                onSearch = controller::setSearchQuery,
                                onCopy = controller::copyOtpCode,
                                onIncrementHotp = controller::incrementHotp,
                                onRename = controller::renameKey,
                                onDelete = controller::deleteKey,
                                onLock = controller::lockVault,
                                onDismissNotice = {
                                    controller.dismissBanner()
                                    controller.dismissClipboardNotice()
                                },
                                onOpenAdd = { showAddScreen = true },
                                onLaunchScan = onLaunchOfflineQrScan,
                            )

                            else -> SettingsScreen(
                                state = state,
                                appearance = appearance,
                                onAppearanceChange = updateAppearance,
                                controller = controller,
                                listState = settingsListState,
                                chromeState = settingsChrome,
                                onExportBackupBytes = onExportBackupBytes,
                                onRequestImportBackupFile = onRequestImportBackupFile,
                            )
                        }
                    }
                }

                val pageOffset = (pagerState.currentPage + pagerState.currentPageOffsetFraction)
                    .coerceIn(0f, navItems.lastIndex.toFloat())
                CompositionLocalProvider(
                    LocalDkBottomBarVisible provides (activeChrome.bottomBarVisible && !WindowInsets.isImeVisible),
                    LocalDkBackdrop provides backdrop,
                ) {
                    DkBottomBar(
                        items = navItems,
                        selectedIndex = pagerState.currentPage,
                        onSelect = { idx ->
                            uiScope.launch { pagerState.animateScrollToPage(idx) }
                        },
                        modifier = Modifier.align(Alignment.BottomCenter),
                        glass = appearance.glassBottomBar,
                        pageOffset = pageOffset,
                    )
                }
            }
        }
    }
}

@Composable
private fun TokensScreen(
    state: AppController.ClientUiState,
    listState: LazyListState,
    chromeState: DkChromeState?,
    onSearch: (String) -> Unit,
    onCopy: (AppController.LiveOtpItem) -> Unit,
    onIncrementHotp: (String) -> Unit,
    onRename: (String, String) -> Unit,
    onDelete: (String) -> Unit,
    onLock: () -> Unit,
    onDismissNotice: () -> Unit,
    onOpenAdd: () -> Unit,
    onLaunchScan: () -> Unit,
) {
    val colors = dkColors()
    var renameTarget by remember { mutableStateOf<AppController.LiveOtpItem?>(null) }
    var deleteTarget by remember { mutableStateOf<AppController.LiveOtpItem?>(null) }
    var checkCodeTarget by remember { mutableStateOf<AppController.LiveOtpItem?>(null) }

    val notice = state.bannerMessage ?: state.clipboardNotice?.let {
        "已复制验证码，将在 ${it.remainingClearSec} 秒后自动清空剪贴板"
    }

    DkScreen(
        title = "Verify",
        listState = listState,
        chromeState = chromeState,
        actions = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (state.appLockEnabled) {
                    DkIconButton(
                        imageVector = Icons.Default.Lock,
                        contentDescription = "锁定应用",
                        onClick = onLock,
                        tint = colors.onBackground,
                    )
                }
                DkIconButton(
                    imageVector = Icons.Default.Add,
                    contentDescription = "添加条目",
                    onClick = onOpenAdd,
                    tint = colors.primary,
                )
            }
        },
        lazyContent = {
            if (state.clockWarning) {
                item(key = "clock-warning") {
                    DkWarningCard(
                        message = "本机时间可能不准确，请先校准系统日期和时间，否则验证码会校验失败。",
                        modifier = Modifier.padding(bottom = DkSpacing.md),
                    )
                }
            }

            if (notice != null) {
                item(key = "notice") {
                    DkSnackbar(
                        message = notice,
                        onDismiss = onDismissNotice,
                        modifier = Modifier.padding(bottom = DkSpacing.md),
                    )
                }
            }

            if (state.items.size > 2 || state.searchQuery.isNotEmpty()) {
                item(key = "search") {
                    DkSearchBar(
                        value = state.searchQuery,
                        onValueChange = { next ->
                            onSearch(next)
                            listState.requestScrollToItem(0)
                        },
                        placeholder = "搜索名称或账号",
                        clearContentDescription = "清除搜索",
                        modifier = Modifier.padding(bottom = DkSpacing.md),
                    )
                }
            }

            if (state.filteredItems.isEmpty()) {
                item(key = "empty") {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        if (state.items.isEmpty()) {
                            DkEmptyState(
                                title = "还没有验证码",
                                description = "扫描配对二维码或手动输入密钥即可离线生成动态口令",
                                icon = Icons.Default.Key,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(DkSpacing.sm, Alignment.CenterHorizontally),
                                verticalArrangement = Arrangement.spacedBy(DkSpacing.sm),
                            ) {
                                DkButton(
                                    text = "扫码添加",
                                    onClick = onLaunchScan,
                                    leadingIcon = Icons.Default.QrCodeScanner,
                                )
                                DkButton(
                                    text = "粘贴或手动输入",
                                    onClick = onOpenAdd,
                                    variant = DkButtonVariant.Tonal,
                                )
                            }
                        } else {
                            DkEmptyState(
                                title = "没有匹配的条目",
                                description = "试试其他关键词，或清空搜索框查看全部条目",
                                icon = DkIcons.search,
                            )
                        }
                    }
                }
            } else {
                items(state.filteredItems, key = { it.keyId }) { item ->
                    TokenCard(
                        item = item,
                        onCopy = { onCopy(item) },
                        onIncrementHotp = { onIncrementHotp(item.keyId) },
                        onRename = { renameTarget = item },
                        onShowCheckCode = { checkCodeTarget = item },
                        onDelete = { deleteTarget = item },
                        modifier = Modifier.padding(bottom = DkSpacing.md),
                    )
                }
            }
        },
    )

    // 重命名弹层
    renameTarget?.let { target ->
        var draft by remember(target.keyId) { mutableStateOf(target.label) }
        DkBottomSheet(
            visible = true,
            onDismiss = { renameTarget = null },
            title = "重命名条目",
        ) {
            DkTextField(
                value = draft,
                onValueChange = { draft = it },
                placeholder = "输入新名称",
            )
            Spacer(Modifier.height(DkSpacing.lg))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(DkSpacing.sm, Alignment.End),
            ) {
                DkButton("取消", { renameTarget = null }, variant = DkButtonVariant.Text)
                DkButton(
                    text = "保存",
                    enabled = draft.isNotBlank(),
                    onClick = {
                        onRename(target.keyId, draft.trim())
                        renameTarget = null
                    },
                )
            }
        }
    }

    // 核对码说明弹窗（按需查看，不在首页卡片刷屏）
    checkCodeTarget?.let { target ->
        DkDialog(
            visible = true,
            title = target.label,
            message = "核对码：${target.fingerprint}\n\n用于与来源应用或网页核对条目是否一致，不包含密钥内容。",
            confirmLabel = "知道了",
            onConfirm = { checkCodeTarget = null },
            onDismiss = { checkCodeTarget = null },
        )
    }

    // 删除确认弹窗
    deleteTarget?.let { target ->
        DkDialog(
            visible = true,
            title = "删除「${target.label}」？",
            message = "删除后无法在本机恢复，请确保已在原服务关闭二次验证或保留了加密备份。",
            confirmLabel = "确认删除",
            dismissLabel = "取消",
            onConfirm = {
                onDelete(target.keyId)
                deleteTarget = null
            },
            onDismiss = { deleteTarget = null },
        )
    }
}

@Composable
private fun TokenCard(
    item: AppController.LiveOtpItem,
    onCopy: () -> Unit,
    onIncrementHotp: () -> Unit,
    onRename: () -> Unit,
    onShowCheckCode: () -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = dkColors()
    val isHotp = item.kind == TokenEntryKind.STANDARD_HOTP
    val urgent = !isHotp && item.remainingSeconds <= 5
    var menuExpanded by remember(item.keyId) { mutableStateOf(false) }

    val subtitle = remember(item.label, item.accountName, item.kind) {
        when {
            item.accountName.isNotBlank() && !item.label.contains(item.accountName, ignoreCase = true) ->
                item.accountName
            isHotp -> "按次刷新"
            else -> null
        }
    }

    // 不对整张卡片设 clickable，确保只有点击显式复制按钮才写入剪贴板
    DkCard(modifier = modifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(DkSpacing.sm),
        ) {
            Column(modifier = Modifier.weight(1f)) {
                DkText(
                    text = item.label,
                    style = DkTextStyle.Subtitle,
                    color = colors.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (subtitle != null) {
                    DkText(
                        text = subtitle,
                        style = DkTextStyle.Caption,
                        color = colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            if (!isHotp) {
                DkStatusTag(
                    text = "${item.remainingSeconds}s",
                    color = if (urgent) colors.error else colors.primary,
                )
            }

            Box {
                DkIconButton(
                    imageVector = Icons.Default.MoreVert,
                    contentDescription = "更多操作",
                    onClick = { menuExpanded = true },
                    tint = colors.onSurfaceVariant,
                )
                DkMenu(
                    expanded = menuExpanded,
                    onDismiss = { menuExpanded = false },
                    modifier = Modifier.widthIn(min = 172.dp),
                ) {
                    DkRow(
                        title = "重命名",
                        leadingIcon = Icons.Default.Edit,
                        showArrow = false,
                        onClick = {
                            menuExpanded = false
                            onRename()
                        },
                    )
                    DkDivider()
                    DkRow(
                        title = "查看核对码",
                        leadingIcon = Icons.Default.Info,
                        showArrow = false,
                        onClick = {
                            menuExpanded = false
                            onShowCheckCode()
                        },
                    )
                    DkDivider()
                    DkRow(
                        title = "删除",
                        leadingIcon = Icons.Default.DeleteOutline,
                        showArrow = false,
                        onClick = {
                            menuExpanded = false
                            onDelete()
                        },
                    )
                }
            }
        }

        Spacer(Modifier.height(DkSpacing.md))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            DkText(
                text = formatMobileOtp(item.code),
                style = DkTextStyle.Headline,
                fontSize = if (item.code.length > 6) 28.sp else 34.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                color = if (urgent) colors.error else colors.primary,
                maxLines = 1,
                modifier = Modifier.weight(1f),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (isHotp) {
                    DkIconButton(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = "刷新下一组验证码",
                        onClick = onIncrementHotp,
                        tint = colors.onSurfaceVariant,
                    )
                }
                DkIconButton(
                    imageVector = Icons.Default.ContentCopy,
                    contentDescription = "复制验证码",
                    onClick = onCopy,
                    tint = colors.primary,
                )
            }
        }

        if (!isHotp) {
            Spacer(Modifier.height(DkSpacing.md))
            LinearProgressIndicator(
                progress = { item.progress.coerceIn(0f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(CircleShape),
                color = if (urgent) colors.error else colors.primary,
                trackColor = colors.surfaceContainerHigh,
            )
        }
    }
}

@Composable
private fun ConfirmPairingScreen(
    request: PairingRequest,
    bannerMessage: String?,
    onDismissBanner: () -> Unit,
    onConfirm: (String) -> Unit,
    onBack: () -> Unit,
) {
    val colors = dkColors()
    var labelDraft by remember(request.uri) { mutableStateOf(request.label) }
    val isMigration = request.kind == PairingKind.MIGRATION

    DkScreen(
        title = "确认添加",
        onBack = onBack,
        backContentDescription = "取消",
    ) {
        if (bannerMessage != null) {
            DkSnackbar(
                message = bannerMessage,
                onDismiss = onDismissBanner,
                modifier = Modifier.padding(bottom = DkSpacing.md),
            )
        }

        DkCard(containerColor = colors.primaryContainer) {
            val sourceHint = request.sourceHint
            if (!sourceHint.isNullOrBlank()) {
                DkText(
                    text = sourceHint,
                    style = DkTextStyle.Label,
                    color = colors.onPrimaryContainer,
                )
                Spacer(Modifier.height(DkSpacing.xs))
            }
            DkText(
                text = request.label,
                style = DkTextStyle.Title,
                color = colors.onPrimaryContainer,
            )
            Spacer(Modifier.height(DkSpacing.lg))
            DkText(
                text = if (isMigration) "共 ${request.accountCount} 个条目 · 首个核对码" else "核对码",
                style = DkTextStyle.Caption,
                color = colors.onPrimaryContainer,
            )
            Spacer(Modifier.height(DkSpacing.xs))
            DkText(
                text = request.checkCode,
                style = DkTextStyle.Headline,
                fontSize = 28.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = colors.onPrimaryContainer,
            )
        }

        Spacer(Modifier.height(DkSpacing.lg))

        if (!isMigration) {
            DkText("条目名称", style = DkTextStyle.Label)
            Spacer(Modifier.height(DkSpacing.sm))
            DkTextField(
                value = labelDraft,
                onValueChange = { labelDraft = it },
                placeholder = "为此验证条目命名",
            )
            Spacer(Modifier.height(DkSpacing.lg))
        }

        DkText(
            text = "请核对来源页面或应用显示的名称与核对码一致。添加后，返回原页面输入 Verify 生成的动态验证码即可完成绑定。",
            style = DkTextStyle.Body,
            color = colors.onSurfaceVariant,
        )

        Spacer(Modifier.height(DkSpacing.xxl))

        DkButton(
            text = if (isMigration) "确认导入 ${request.accountCount} 个条目" else "确认添加",
            onClick = { onConfirm(labelDraft) },
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(DkSpacing.sm))
        DkButton(
            text = "取消",
            onClick = onBack,
            variant = DkButtonVariant.Text,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun AddTokenScreen(
    initialRawInput: String?,
    onConsumeInitialRaw: () -> Unit,
    bannerMessage: String?,
    onDismissBanner: () -> Unit,
    onLaunchScan: () -> Unit,
    onImportSmart: (String, String?) -> Unit,
    onImportManual: (StandardOtpType, String, String, StandardOtpAlgorithm, Int, Int, Long) -> Unit,
    onBack: () -> Unit,
) {
    val colors = dkColors()
    var modeIndex by rememberSaveable { mutableIntStateOf(0) }

    // 粘贴 / 智能识别
    var rawInput by rememberSaveable { mutableStateOf("") }
    var smartLabel by rememberSaveable { mutableStateOf("") }

    // 手动输入（核心两项 + 折叠高级选项）
    var manualName by rememberSaveable { mutableStateOf("") }
    var manualSecret by rememberSaveable { mutableStateOf("") }
    var showAdvanced by rememberSaveable { mutableStateOf(false) }
    var stdType by remember { mutableStateOf(StandardOtpType.TOTP) }
    var stdAlg by remember { mutableStateOf(StandardOtpAlgorithm.SHA1) }
    var stdDigits by rememberSaveable { mutableIntStateOf(6) }
    var stdPeriodOrCounter by rememberSaveable { mutableStateOf("30") }

    LaunchedEffect(initialRawInput) {
        if (!initialRawInput.isNullOrBlank()) {
            modeIndex = 0
            rawInput = initialRawInput
            onConsumeInitialRaw()
        }
    }

    val preview = remember(rawInput) {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) null
        else try {
            when {
                trimmed.startsWith("otpauth-migration://", ignoreCase = true) -> {
                    val list = StandardOtpEngine.parseMigrationUri(trimmed)
                    Triple(true, "已识别批量迁移内容（共 ${list.size} 项）", null)
                }
                trimmed.startsWith("otpauth://", ignoreCase = true) -> {
                    val acc = StandardOtpEngine.parseOtpAuthUri(trimmed)
                    Triple(true, "已识别验证链接：${acc.displayLabel()}", acc.displayLabel())
                }
                else -> {
                    val parsed = KeyPayload.parseInputOrUri(trimmed)
                    val fp = parsed.payload.fingerprint
                    val sug = parsed.suggestedLabel
                    parsed.payload.close()
                    Triple(true, "已识别离线密钥（核对码 $fp）", sug)
                }
            }
        } catch (e: OffOtpException) {
            Triple(false, e.errorCode.userMessage, null)
        } catch (e: Exception) {
            Triple(false, "格式无法识别，请检查粘贴内容是否完整", null)
        }
    }

    DkScreen(
        title = "添加条目",
        onBack = onBack,
        backContentDescription = "返回",
    ) {
        if (bannerMessage != null) {
            DkSnackbar(
                message = bannerMessage,
                onDismiss = onDismissBanner,
                modifier = Modifier.padding(bottom = DkSpacing.md),
            )
        }

        DkButton(
            text = "扫描二维码",
            onClick = onLaunchScan,
            leadingIcon = Icons.Default.QrCodeScanner,
            modifier = Modifier.fillMaxWidth(),
        )

        Spacer(Modifier.height(DkSpacing.lg))

        DkSegmented(
            options = listOf(0, 1),
            selected = modeIndex,
            onSelect = { modeIndex = it },
            label = { if (it == 0) "粘贴导入" else "手动输入" },
        )

        Spacer(Modifier.height(DkSpacing.lg))

        if (modeIndex == 0) {
            DkCard {
                DkText(
                    text = "粘贴配对链接、密钥或批量迁移内容，Verify 会自动识别。导入后原始密钥会加密保存并隐藏。",
                    style = DkTextStyle.Caption,
                    color = colors.onSurfaceVariant,
                )
                Spacer(Modifier.height(DkSpacing.md))
                DkTextField(
                    value = smartLabel,
                    onValueChange = { smartLabel = it },
                    placeholder = "名称（可选，如 GitHub）",
                )
                Spacer(Modifier.height(DkSpacing.md))
                DkTextArea(
                    value = rawInput,
                    onValueChange = { rawInput = it },
                    placeholder = "在此粘贴配对链接或密钥",
                )
                preview?.let { (ok, msg, suggested) ->
                    Spacer(Modifier.height(DkSpacing.sm))
                    DkText(
                        text = msg + if (suggested != null && smartLabel.isBlank()) " · 建议名称：$suggested" else "",
                        style = DkTextStyle.Caption,
                        color = if (ok) colors.positive else colors.error,
                    )
                }
                Spacer(Modifier.height(DkSpacing.lg))
                DkButton(
                    text = "确认添加",
                    enabled = preview?.first == true,
                    onClick = {
                        onImportSmart(rawInput, smartLabel.ifBlank { null })
                        rawInput = ""
                        smartLabel = ""
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        } else {
            DkCard {
                DkText(
                    text = "填写名称与服务方提供的密钥即可添加常见动态验证码。",
                    style = DkTextStyle.Caption,
                    color = colors.onSurfaceVariant,
                )
                Spacer(Modifier.height(DkSpacing.md))
                DkTextField(
                    value = manualName,
                    onValueChange = { manualName = it },
                    placeholder = "名称（如 GitHub、邮箱）",
                )
                Spacer(Modifier.height(DkSpacing.md))
                DkTextField(
                    value = manualSecret,
                    onValueChange = { manualSecret = it },
                    placeholder = "密钥（字母与数字组合）",
                )
                Spacer(Modifier.height(DkSpacing.lg))
                DkButton(
                    text = "确认添加",
                    enabled = manualSecret.isNotBlank(),
                    onClick = {
                        val trimmedSecret = manualSecret.trim()
                        // 如果用户把 48 位 KOTP 密钥填到了手动页，也智能兼容
                        val parsedKotp = runCatching { KeyPayload.parse(trimmedSecret).use { true } }.getOrDefault(false)
                        if (parsedKotp) {
                            onImportSmart(trimmedSecret, manualName.ifBlank { null })
                        } else {
                            val num = stdPeriodOrCounter.toLongOrNull()
                                ?: if (stdType == StandardOtpType.TOTP) 30L else 0L
                            onImportManual(
                                stdType,
                                trimmedSecret,
                                manualName.trim().ifBlank { "未命名条目" },
                                stdAlg,
                                stdDigits,
                                if (stdType == StandardOtpType.TOTP) num.toInt().coerceIn(5, 300) else 30,
                                if (stdType == StandardOtpType.HOTP) num.coerceAtLeast(0L) else 0L,
                            )
                        }
                        manualName = ""
                        manualSecret = ""
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Spacer(Modifier.height(DkSpacing.md))

            DkExpandableCard(
                title = "高级选项（类型、位数、算法）",
                expanded = showAdvanced,
                onExpandedChange = { showAdvanced = it },
            ) {
                DkText("验证类型", style = DkTextStyle.Caption)
                Spacer(Modifier.height(DkSpacing.xs))
                DkChipGroup(
                    options = listOf(StandardOtpType.TOTP, StandardOtpType.HOTP),
                    selected = stdType,
                    onSelect = {
                        stdType = it
                        stdPeriodOrCounter = if (it == StandardOtpType.TOTP) "30" else "0"
                    },
                    label = { if (it == StandardOtpType.TOTP) "按时间刷新 (TOTP)" else "按次刷新 (HOTP)" },
                )

                Spacer(Modifier.height(DkSpacing.md))
                DkText("验证码位数", style = DkTextStyle.Caption)
                Spacer(Modifier.height(DkSpacing.xs))
                DkChipGroup(
                    options = listOf(6, 8),
                    selected = stdDigits,
                    onSelect = { stdDigits = it },
                    label = { "${it} 位" },
                )

                Spacer(Modifier.height(DkSpacing.md))
                DkText("摘要算法", style = DkTextStyle.Caption)
                Spacer(Modifier.height(DkSpacing.xs))
                DkChipGroup(
                    options = StandardOtpAlgorithm.entries,
                    selected = stdAlg,
                    onSelect = { stdAlg = it },
                    label = { it.uriName },
                )

                Spacer(Modifier.height(DkSpacing.md))
                DkText(
                    text = if (stdType == StandardOtpType.TOTP) "刷新周期（秒）" else "初始计数",
                    style = DkTextStyle.Caption,
                )
                Spacer(Modifier.height(DkSpacing.xs))
                DkNumberField(
                    value = stdPeriodOrCounter,
                    onValueChange = { stdPeriodOrCounter = it },
                    range = if (stdType == StandardOtpType.TOTP) 5..300 else 0..999999,
                )
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    state: AppController.ClientUiState,
    appearance: AppearanceState,
    onAppearanceChange: (AppearanceState) -> Unit,
    controller: AppController,
    listState: LazyListState,
    chromeState: DkChromeState?,
    onExportBackupBytes: (ByteArray) -> Unit,
    onRequestImportBackupFile: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val isMiuix = LocalDkUiMode.current == DkUiMode.Miuix

    var confirmDisableCaptureGuard by remember { mutableStateOf(false) }
    var showAppLockSheet by remember { mutableStateOf(false) }
    var backupSheetMode by remember { mutableStateOf<BackupSheetMode?>(null) }

    DkScreen(
        title = "设置",
        listState = listState,
        chromeState = chromeState,
    ) {
        val settingsBanner = state.bannerMessage
        if (settingsBanner != null) {
            DkSnackbar(
                message = settingsBanner,
                onDismiss = controller::dismissBanner,
                modifier = Modifier.padding(bottom = DkSpacing.sm),
            )
        }

        // 1. 外观（精简保留三项：界面风格、深浅模式、液态玻璃底栏）
        DkSection(title = "外观") {
            Column {
                DkGroupItem(index = 0, count = 3) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = DkSpacing.lg, vertical = DkSpacing.md),
                        verticalArrangement = Arrangement.spacedBy(DkSpacing.sm),
                    ) {
                        DkText("界面风格", style = DkTextStyle.Body)
                        DkSegmented(
                            options = listOf(DkUiMode.Miuix, DkUiMode.Material),
                            selected = appearance.uiMode,
                            onSelect = { onAppearanceChange(appearance.copy(uiMode = it)) },
                            label = { if (it == DkUiMode.Miuix) "Miuix" else "Material 3" },
                        )
                    }
                    if (isMiuix) DkDivider(Modifier.padding(horizontal = DkSpacing.lg))
                }

                DkGroupItem(index = 1, count = 3) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = DkSpacing.lg, vertical = DkSpacing.md),
                        verticalArrangement = Arrangement.spacedBy(DkSpacing.sm),
                    ) {
                        DkText("深浅模式", style = DkTextStyle.Body)
                        DkSegmented(
                            options = VerifyColorChoice.entries,
                            selected = appearance.colorChoice,
                            onSelect = { onAppearanceChange(appearance.copy(colorChoice = it)) },
                            label = { it.label },
                        )
                    }
                    if (isMiuix) DkDivider(Modifier.padding(horizontal = DkSpacing.lg))
                }

                DkGroupItem(index = 2, count = 3) {
                    DkSwitchRow(
                        title = "液态玻璃底栏",
                        summary = "悬浮底栏启用实时折射效果",
                        checked = appearance.glassBottomBar,
                        onCheckedChange = { onAppearanceChange(appearance.copy(glassBottomBar = it)) },
                    )
                }
            }
        }

        // 2. 安全
        DkSection(title = "安全") {
            Column {
                DkGroupItem(index = 0, count = 2) {
                    DkSwitchRow(
                        title = "防截屏保护",
                        summary = "禁止截屏、录屏及后台预览验证码",
                        leadingIcon = Icons.Default.Security,
                        checked = state.screenCaptureProtected,
                        onCheckedChange = { enable ->
                            if (enable) controller.setUserScreenCaptureProtection(true)
                            else confirmDisableCaptureGuard = true
                        },
                    )
                    if (isMiuix) DkDivider(Modifier.padding(horizontal = DkSpacing.lg))
                }

                DkGroupItem(index = 1, count = 2) {
                    DkArrowRow(
                        title = "应用锁",
                        summary = if (state.appLockEnabled) "已开启 · 离开应用自动锁定" else "未开启",
                        leadingIcon = Icons.Default.Lock,
                        onClick = { showAppLockSheet = true },
                    )
                }
            }
        }

        // 3. 备份与恢复
        DkSection(title = "备份与恢复") {
            Column {
                DkGroupItem(index = 0, count = 2) {
                    DkArrowRow(
                        title = "导出加密备份",
                        summary = "保存为加密的 .kotp 文件，换机时可恢复",
                        leadingIcon = Icons.Default.UploadFile,
                        onClick = { backupSheetMode = BackupSheetMode.EXPORT },
                    )
                    if (isMiuix) DkDivider(Modifier.padding(horizontal = DkSpacing.lg))
                }

                DkGroupItem(index = 1, count = 2) {
                    DkArrowRow(
                        title = "导入加密备份",
                        summary = "从 .kotp 备份文件合并已有条目",
                        leadingIcon = Icons.Default.Download,
                        onClick = { backupSheetMode = BackupSheetMode.IMPORT },
                    )
                }
            }
        }

        // 4. 关于
        DkSection(title = "关于") {
            Column {
                DkGroupItem(index = 0, count = 2) {
                    DkRow(
                        title = "Verify",
                        summary = "离线动态验证码 · 无需联网",
                        trailing = {
                            DkText(
                                text = "v${BuildConfig.VERSION_NAME}",
                                style = DkTextStyle.Caption,
                                fontFamily = FontFamily.Monospace,
                            )
                        },
                    )
                    if (isMiuix) DkDivider(Modifier.padding(horizontal = DkSpacing.lg))
                }

                DkGroupItem(index = 1, count = 2) {
                    DkRow(
                        title = "时间提示",
                        summary = "验证码依据本机时间生成。若验证失败，请核对设备日期与时间。",
                    )
                }
            }
        }
    }

    // 关闭防截屏二次确认
    DkDialog(
        visible = confirmDisableCaptureGuard,
        title = "关闭防截屏保护？",
        message = "关闭后首页验证码可能被截屏、录屏或出现在后台缩略图中。添加与确认页仍会始终开启防截屏。",
        confirmLabel = "确认关闭",
        dismissLabel = "保持开启",
        onConfirm = {
            controller.setUserScreenCaptureProtection(false)
            confirmDisableCaptureGuard = false
        },
        onDismiss = { confirmDisableCaptureGuard = false },
    )

    // 应用锁弹层
    if (showAppLockSheet) {
        var pass by remember { mutableStateOf("") }
        var saving by remember { mutableStateOf(false) }
        DkBottomSheet(
            visible = true,
            onDismiss = { if (!saving) showAppLockSheet = false },
            title = if (state.appLockEnabled) "管理应用锁" else "开启应用锁",
        ) {
            DkText(
                text = "设置 6 位及以上密码，每次重新打开 Verify 时需要验证密码。",
                style = DkTextStyle.Caption,
            )
            Spacer(Modifier.height(DkSpacing.md))
            DkPasswordField(
                value = pass,
                onValueChange = { pass = it },
                label = if (state.appLockEnabled) "输入新密码（至少 6 位）" else "设置密码（至少 6 位）",
                enabled = !saving,
            )
            Spacer(Modifier.height(DkSpacing.lg))
            DkButton(
                text = if (saving) "处理中…" else if (state.appLockEnabled) "更新密码" else "开启应用锁",
                enabled = !saving && pass.length >= 6,
                onClick = {
                    val target = pass
                    saving = true
                    scope.launch {
                        val ok = withContext(Dispatchers.IO) { controller.setAppLockPassphrase(target) }
                        saving = false
                        if (ok) showAppLockSheet = false
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
            if (state.appLockEnabled) {
                Spacer(Modifier.height(DkSpacing.sm))
                DkButton(
                    text = "关闭应用锁",
                    enabled = !saving,
                    variant = DkButtonVariant.Text,
                    onClick = {
                        controller.disableAppLock()
                        showAppLockSheet = false
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }

    // 导出 / 导入加密备份弹层
    backupSheetMode?.let { mode ->
        var pass by remember { mutableStateOf("") }
        var processing by remember { mutableStateOf(false) }
        val isExport = mode == BackupSheetMode.EXPORT
        DkBottomSheet(
            visible = true,
            onDismiss = { if (!processing) backupSheetMode = null },
            title = if (isExport) "导出加密备份" else "导入加密备份",
        ) {
            DkText(
                text = if (isExport) {
                    "请为备份文件设置一个密码（至少 6 位），恢复时需使用相同密码。"
                } else {
                    "输入导出时设置的备份密码，随后选择 .kotp 备份文件，已有条目不会被覆盖。"
                },
                style = DkTextStyle.Caption,
            )
            Spacer(Modifier.height(DkSpacing.md))
            DkPasswordField(
                value = pass,
                onValueChange = { pass = it },
                label = "备份密码（至少 6 位）",
                enabled = !processing,
            )
            Spacer(Modifier.height(DkSpacing.lg))
            DkButton(
                text = if (processing) "正在加密…" else if (isExport) "选择保存位置" else "选择备份文件",
                enabled = !processing && pass.length >= 6,
                onClick = {
                    val secret = pass
                    if (isExport) {
                        processing = true
                        scope.launch {
                            val bytes = withContext(Dispatchers.IO) { controller.exportEncryptedVault(secret) }
                            processing = false
                            if (bytes != null) {
                                backupSheetMode = null
                                onExportBackupBytes(bytes)
                            }
                        }
                    } else {
                        backupSheetMode = null
                        onRequestImportBackupFile(secret)
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun LockScreen(
    banner: String?,
    onDismissBanner: () -> Unit,
    onUnlock: suspend (String) -> Boolean,
) {
    val colors = dkColors()
    val scope = rememberCoroutineScope()
    var pass by remember { mutableStateOf("") }
    var unlocking by remember { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.background)
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .imePadding()
            .padding(DkSpacing.xxl),
        contentAlignment = Alignment.Center,
    ) {
        DkCard(
            modifier = Modifier
                .widthIn(max = DkLayout.dialogMaxWidth)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            contentPadding = PaddingValues(DkSpacing.xxl),
            cornerRadius = DkRadius.xl,
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(DkSpacing.md),
            ) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(CircleShape)
                        .background(colors.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    DkIcon(Icons.Default.Lock, tint = colors.onPrimaryContainer)
                }
                DkText("Verify 已锁定", style = DkTextStyle.Title)
                DkText(
                    text = "输入应用锁密码查看验证码",
                    style = DkTextStyle.Caption,
                    color = colors.onSurfaceVariant,
                )
                Spacer(Modifier.height(DkSpacing.xs))
                DkPasswordField(
                    value = pass,
                    onValueChange = {
                        pass = it
                        if (banner != null) onDismissBanner()
                    },
                    label = "应用锁密码",
                    enabled = !unlocking,
                )
                if (banner != null) {
                    DkWarningCard(message = banner)
                }
                DkButton(
                    text = if (unlocking) "验证中…" else "解锁",
                    enabled = pass.isNotEmpty() && !unlocking,
                    onClick = {
                        val candidate = pass
                        unlocking = true
                        scope.launch {
                            onUnlock(candidate)
                            unlocking = false
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}
