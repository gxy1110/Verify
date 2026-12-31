package com.offotp.desktop

import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import com.offotp.client.state.AppController
import com.offotp.client.vault.VaultRepository

fun main() = application {
    val bridge = remember { DesktopPlatformBridge() }
    val result = androidx.compose.runtime.produceState<Result<AppController>?>(null) {
        value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching { AppController(platform = bridge, vault = VaultRepository(bridge)) }
        }
    }.value
    val controller = result?.getOrNull()

    val windowState = rememberWindowState(width = 1040.dp, height = 700.dp)
    val appIcon = remember {
        runCatching {
            val bytes = DesktopPlatformBridge::class.java.getResourceAsStream("/app-icon.png")?.use { it.readBytes() }
            bytes?.let { BitmapPainter(org.jetbrains.skia.Image.makeFromEncoded(it).toComposeImageBitmap()) }
        }.getOrNull()
    }

    Window(
        onCloseRequest = {
            controller?.close()
            exitApplication()
        },
        state = windowState,
        icon = appIcon,
        title = "Verify · 离线验证器"
    ) {
        window.minimumSize = java.awt.Dimension(860, 560)
        when {
            controller != null -> DesktopApp(controller = controller, bridge = bridge)
            result == null -> androidx.compose.material3.Text("正在打开本地口令库…")
            else -> androidx.compose.material3.Text("无法读取本地口令库，请检查密钥和数据文件后重新打开。已保留原始文件。")
        }
    }
}
