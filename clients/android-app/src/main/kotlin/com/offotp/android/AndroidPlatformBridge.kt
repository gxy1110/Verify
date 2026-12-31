package com.offotp.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.view.WindowManager
import com.offotp.client.platform.PlatformBridge
import java.nio.file.Path

/**
 * Android 11+ (API 30+) 原生安全能力桥接：
 * - Android 13+ (API 33+) 复制动态口令自动附加 EXTRA_IS_SENSITIVE 隐藏剪贴板弹窗与输入法历史
 * - 动态控制 FLAG_SECURE（防截屏/防录屏/防后台任务缩略图泄露）
 */
class AndroidPlatformBridge(
    private val activity: Activity
) : PlatformBridge {

    override val platformName: String = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
    override val supportsCameraQrScan: Boolean = true
    override val supportsImageQrDecode: Boolean = false

    override fun getAppDataDir(): Path = activity.filesDir.toPath().resolve("offotp_vault")

    override fun copySensitiveToClipboard(text: String) {
        activity.runOnUiThread {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@runOnUiThread
            val clip = ClipData.newPlainText("OFFOTP", text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            } else {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
            cm.setPrimaryClip(clip)
        }
    }

    override fun clearClipboardIfMatches(expected: String) {
        activity.runOnUiThread {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@runOnUiThread
            val current = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
            if (current == expected) {
                if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip()
                else cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }

    override fun setScreenCaptureProtected(protected: Boolean) {
        activity.runOnUiThread {
            if (protected) {
                activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    override fun restrictFilePermissions(path: Path) {
        // Android app internal filesDir is already private per UID (0700)
        try {
            path.toFile().setReadable(true, true)
            path.toFile().setWritable(true, true)
        } catch (_: Exception) {
        }
    }
}
