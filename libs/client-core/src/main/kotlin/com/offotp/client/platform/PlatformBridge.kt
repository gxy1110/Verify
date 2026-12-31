package com.offotp.client.platform

import java.nio.file.Path

/**
 * 跨平台原生能力抽象接口（Android 与 Windows/Linux 各自提供最小实现）。
 */
interface PlatformBridge {
    val platformName: String
    val supportsCameraQrScan: Boolean
    val supportsImageQrDecode: Boolean

    fun getAppDataDir(): Path

    /** 复制敏感动态口令到剪贴板（Android 13+ 设 EXTRA_IS_SENSITIVE；Windows 排除剪贴板历史） */
    fun copySensitiveToClipboard(text: String)

    /** 仅当剪贴板内容仍为刚才复制的动态口令时清空，避免误清用户其他内容 */
    fun clearClipboardIfMatches(expected: String)

    /** 切换防截屏保护（Android 控制 FLAG_SECURE；桌面端可安全忽略） */
    fun setScreenCaptureProtected(protected: Boolean)

    /** 为本地敏感文件设置仅当前用户可读写权限 */
    fun restrictFilePermissions(path: Path)
}
