package com.offotp.android

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.lifecycleScope
import com.offotp.client.state.AppController
import com.offotp.client.state.GridLensRequest
import com.offotp.client.state.PairingRequest
import com.offotp.client.vault.VaultRepository
import com.offotp.core.VaultCrypto
import dev.daji.designkit.core.theme.DkTheme
import dev.daji.designkit.ui.DkDialog
import dev.daji.designkit.ui.dkColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private lateinit var controller: AppController
    private var pendingPairing by mutableStateOf<PairingRequest?>(null)
    private var pendingRawScan by mutableStateOf<String?>(null)
    private var pendingExportBytes: ByteArray? = null
    private var pendingImportPass: String? = null
    private var scanning = false

    private fun notifyUser(message: String) =
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()

    /**
     * 处理两种外部对接入口：
     * 1. 通用深链（ACTION_VIEW: kotp://v1, offotp://v1, otpauth://, otpauth-migration://）
     * 2. 向下兼容的 GridLens 同机配对通道（com.offotp.android.PAIR + ContentProvider）
     * 任何外部传入内容均只进入核对确认页，禁止静默导入。
     */
    private fun receive(request: Intent?) {
        val uri = request?.data ?: return
        val action = request.action

        // 1. 兼容已有 GridLens 同机配对通道
        if (action == "com.offotp.android.PAIR" &&
            uri.scheme == "content" &&
            uri.authority in setOf("com.gridlens.app.pair", "com.gridlens.app.debug.pair")
        ) {
            request.data = null
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    runCatching {
                        contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readLine() }
                            ?.let { GridLensRequest.parse(it) }
                            ?.let { PairingRequest.fromGridLens(it) }
                    }.getOrNull()
                }
                if (result == null) notifyUser("配对请求无效或已过期，请返回原应用重试")
                else pendingPairing = result
            }
            return
        }

        // 2. 通用外部深链（任意网页或其他 App 一键添加）
        val scheme = uri.scheme?.lowercase()
        if (action == Intent.ACTION_VIEW &&
            scheme in setOf("kotp", "offotp", "otpauth", "otpauth-migration")
        ) {
            request.data = null
            val parsed = PairingRequest.parse(uri.toString(), sourceHint = "来自外部链接")
            if (parsed == null) {
                notifyUser("无法识别该配对链接，请确认内容有效后重试")
            } else {
                pendingPairing = parsed
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        receive(intent)
    }

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        scanning = false
        if (result.resultCode == RESULT_OK) {
            val raw = result.data?.getStringExtra(OfflineQrScannerActivity.EXTRA_QR_TEXT)?.trim()
            if (!raw.isNullOrEmpty()) {
                val parsed = PairingRequest.parse(raw, sourceHint = "来自二维码")
                if (parsed != null) {
                    pendingPairing = parsed
                } else {
                    pendingRawScan = raw
                }
            }
        }
    }

    private val createBackupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val bytes = pendingExportBytes
        pendingExportBytes = null
        if (uri != null && bytes != null) {
            lifecycleScope.launch {
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        checkNotNull(contentResolver.openOutputStream(uri)).use { it.write(bytes) }
                    }.isSuccess
                }
                notifyUser(if (ok) "加密备份已保存" else "备份写入失败，请检查存储位置")
            }
        }
    }

    private val openBackupLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        val pass = pendingImportPass
        pendingImportPass = null
        if (uri != null && !pass.isNullOrEmpty()) {
            lifecycleScope.launch {
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        val bytes = checkNotNull(contentResolver.openInputStream(uri)).use { it.readBytes() }
                        controller.importEncryptedVault(bytes, pass)
                    }.getOrDefault(false)
                }
                if (!ok) notifyUser("无法导入备份，请检查文件和密码")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // 首帧即启用防截屏保护，后续由 AppController 按用户设置与敏感页面规则动态管理
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val bridge = AndroidPlatformBridge(this)
        receive(intent)

        lifecycleScope.launch {
            val ready = withContext(Dispatchers.IO) {
                runCatching {
                    AppController(bridge, VaultRepository(bridge, VaultCrypto.MOBILE_BALANCED_PROFILE))
                }.getOrNull()
            }
            if (ready == null) {
                val appearance = AppearancePreferences.load(this@MainActivity)
                setContent {
                    DkTheme(uiMode = appearance.uiMode, config = appearance.toThemeConfig()) {
                        Box(Modifier.fillMaxSize().background(dkColors().background)) {
                            DkDialog(
                                visible = true,
                                title = "无法读取本地数据",
                                message = "请检查存储空间与应用权限。原始数据已完整保留，未做任何清理。",
                                confirmLabel = "关闭",
                                onConfirm = { finish() },
                                onDismiss = { finish() },
                            )
                        }
                    }
                }
                return@launch
            }

            controller = ready
            setContent {
                MobileApp(
                    controller = controller,
                    pendingPairing = pendingPairing,
                    pendingRawScan = pendingRawScan,
                    onConsumePairing = { pendingPairing = null },
                    onConsumeRawScan = { pendingRawScan = null },
                    onLaunchOfflineQrScan = {
                        scanning = true
                        qrScanLauncher.launch(Intent(this@MainActivity, OfflineQrScannerActivity::class.java))
                    },
                    onExportBackupBytes = { bytes ->
                        pendingExportBytes = bytes
                        createBackupLauncher.launch("verify-backup.kotp")
                    },
                    onRequestImportBackupFile = { pass ->
                        pendingImportPass = pass
                        openBackupLauncher.launch(arrayOf("*/*"))
                    },
                )
            }
        }
    }

    override fun onStop() {
        // 离开应用时自动锁定（排除系统文件选择器、扫码页及屏幕旋转）
        if (::controller.isInitialized &&
            !isChangingConfigurations &&
            pendingImportPass == null &&
            pendingExportBytes == null &&
            !scanning
        ) {
            controller.lockVault()
        }
        super.onStop()
    }

    override fun onDestroy() {
        super.onDestroy()
        if (::controller.isInitialized) {
            controller.close()
        }
    }
}
