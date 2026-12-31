package com.offotp.android

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.offotp.client.state.AppController
import com.offotp.client.vault.VaultRepository
import com.offotp.core.VaultCrypto
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.*
import android.widget.Toast

class MainActivity : ComponentActivity() {

    private lateinit var controller: AppController
    private fun notifyUser(message: String) = Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    private fun receive(request: Intent?) {
        val uri = request?.data ?: return
        if (request.action != "com.offotp.android.PAIR" || uri.scheme != "content" ||
            uri.authority !in setOf("com.gridlens.app.pair", "com.gridlens.app.debug.pair")) return
        request.data = null
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readLine() }
                        ?.let { com.offotp.client.state.GridLensRequest.parse(it) }
                }.getOrNull()
            }
            if (result == null) notifyUser("配对请求无效或已过期，请返回 GridLens 重试")
            else pendingScannedQr = result.uri
        }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        receive(intent)
    }
    private var pendingScannedQr by mutableStateOf<String?>(null)
    private var pendingExportBytes: ByteArray? = null
    private var pendingImportPass: String? = null

    private var scanning = false
    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        scanning = false
        if (result.resultCode == RESULT_OK) {
            pendingScannedQr = result.data?.getStringExtra(OfflineQrScannerActivity.EXTRA_QR_TEXT)
        }
    }

    private val createBackupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val bytes = pendingExportBytes
        pendingExportBytes = null
        if (uri != null && bytes != null) {
            lifecycleScope.launch {
                if (!withContext(Dispatchers.IO) { runCatching {
                    checkNotNull(contentResolver.openOutputStream(uri)).use { it.write(bytes) }
                }.isSuccess }) notifyUser("备份写入失败，请检查目标位置")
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
                if (!withContext(Dispatchers.IO) { runCatching {
                    val bytes = checkNotNull(contentResolver.openInputStream(uri)).use { it.readBytes() }
                    controller.importEncryptedVault(bytes, pass)
                }.getOrDefault(false) }) notifyUser("无法导入备份，请检查文件和密码")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // 启动首帧即加防截屏标志，随后由 AppController 按用户配置与高敏页规则动态接管
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val bridge = AndroidPlatformBridge(this)
        receive(intent)
        lifecycleScope.launch {
            val ready = withContext(Dispatchers.IO) {
                runCatching { AppController(bridge, VaultRepository(bridge, VaultCrypto.MOBILE_BALANCED_PROFILE)) }.getOrNull()
            }
            if (ready == null) {
                setContent { androidx.compose.material3.AlertDialog(
                    onDismissRequest = { finish() },
                    title = { androidx.compose.material3.Text("无法读取本地口令库") },
                    text = { androidx.compose.material3.Text("请检查存储和密钥文件。已保留原始文件，未重建口令库。") },
                    confirmButton = { androidx.compose.material3.TextButton({ finish() }) { androidx.compose.material3.Text("关闭") } }
                ) }
                return@launch
            }
            controller = ready
            setContent {
            MobileApp(
                controller = controller,
                pendingScannedQr = pendingScannedQr,
                onConsumeScannedQr = { pendingScannedQr = null },
                onLaunchOfflineQrScan = {
                    scanning = true
                    qrScanLauncher.launch(Intent(this@MainActivity, OfflineQrScannerActivity::class.java))
                },
                onExportBackupBytes = { bytes ->
                    pendingExportBytes = bytes
                    createBackupLauncher.launch("kotp-vault-backup.kotp")
                },
                onRequestImportBackupFile = { pass ->
                    pendingImportPass = pass
                    openBackupLauncher.launch(arrayOf("*/*"))
                }
            )
            }
        }
    }

    override fun onStop() {
        // Lock when leaving Verify, including switching back to GridLens.
        if (::controller.isInitialized && !isChangingConfigurations && pendingImportPass == null &&
            pendingExportBytes == null && !scanning) controller.lockVault()
        super.onStop()
    }

    override fun onDestroy() {
        super.onDestroy()
        if (::controller.isInitialized) {
            controller.close()
        }
    }
}
