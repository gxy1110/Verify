package com.offotp.desktop

import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.client.j2se.BufferedImageLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.offotp.client.platform.PlatformBridge
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.win32.StdCallLibrary
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import javax.imageio.ImageIO

/**
 * Windows / Linux 桌面平台原生能力桥接：
 * - Windows 下使用 Win32 剪贴板排除格式标记（CanIncludeInClipboardHistory=0 等），避免动态码进入 Win+V 历史或云剪贴板
 * - Linux 下通过 POSIX 600 权限保护本地敏感文件
 * - 本地纯离线二维码图片解码与渲染（ZXing，零联网）
 */
class DesktopPlatformBridge(
    private val customDataDir: Path? = null
) : PlatformBridge {

    private val isWindows = System.getProperty("os.name").lowercase().contains("win")

    override val platformName: String = if (isWindows) "Windows Desktop" else "Linux Desktop"
    override val supportsCameraQrScan: Boolean = false
    override val supportsImageQrDecode: Boolean = true

    override fun getAppDataDir(): Path {
        if (customDataDir != null) return customDataDir
        return if (isWindows) {
            val localAppData = System.getenv("LOCALAPPDATA")
            if (!localAppData.isNullOrBlank()) Path.of(localAppData, "OFFOTP")
            else Path.of(System.getProperty("user.home"), ".offotp")
        } else {
            val xdg = System.getenv("XDG_DATA_HOME")
            if (!xdg.isNullOrBlank()) Path.of(xdg, "offotp")
            else Path.of(System.getProperty("user.home"), ".local", "share", "offotp")
        }
    }

    override fun copySensitiveToClipboard(text: String) {
        if (isWindows && tryCopyWindowsSensitiveClipboard(text)) {
            return
        }
        try {
            val cb = Toolkit.getDefaultToolkit().systemClipboard
            cb.setContents(StringSelection(text), null)
        } catch (_: Exception) {
        }
    }

    override fun clearClipboardIfMatches(expected: String) {
        try {
            val cb = Toolkit.getDefaultToolkit().systemClipboard
            if (cb.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                val current = cb.getData(DataFlavor.stringFlavor) as? String
                if (current == expected) {
                    cb.setContents(StringSelection(""), null)
                }
            }
        } catch (_: Exception) {
        }
    }

    override fun setScreenCaptureProtected(protected: Boolean) {
        // Desktop OS lacks universal app-level FLAG_SECURE equivalent; no-op cleanly
    }

    override fun restrictFilePermissions(path: Path) {
        if (isWindows) return
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        } catch (_: Exception) {
        }
    }

    /** 纯离线解析本地二维码图片（PNG/JPG/BMP 等） */
    fun decodeQrFromImageFile(file: File): String? {
        val img: BufferedImage = ImageIO.read(file) ?: return null
        val source = BufferedImageLuminanceSource(img)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        val hints = mapOf(
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8"
        )
        return try {
            MultiFormatReader().decode(bitmap, hints).text
        } catch (_: Exception) {
            null
        }
    }

    /** 纯离线生成二维码 ImageBitmap 供桌面详情页展示 */
    fun generateQrBitmap(content: String, sizePx: Int = 240): ImageBitmap {
        val hints = mapOf(
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val img = BufferedImage(sizePx, sizePx, BufferedImage.TYPE_INT_ARGB)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                img.setRGB(x, y, if (matrix.get(x, y)) 0xFF111827.toInt() else 0xFFFFFFFF.toInt())
            }
        }
        val baos = ByteArrayOutputStream()
        ImageIO.write(img, "PNG", baos)
        return org.jetbrains.skia.Image.makeFromEncoded(baos.toByteArray()).toComposeImageBitmap()
    }

    private fun tryCopyWindowsSensitiveClipboard(text: String): Boolean {
        return try {
            val u32 = WinUser32.INSTANCE
            val k32 = WinKernel32.INSTANCE
            if (!u32.OpenClipboard(null)) return false
            try {
                u32.EmptyClipboard()
                // 1. CF_UNICODETEXT = 13
                val utf16 = (text + "\u0000").toByteArray(StandardCharsets.UTF_16LE)
                setClipboardBytes(u32, k32, 13, utf16)

                // 2. Exclude from Win10/11 Clipboard History & Cloud Sync
                val fmtExcludeHistory = u32.RegisterClipboardFormatW(WString("CanIncludeInClipboardHistory"))
                val fmtExcludeCloud = u32.RegisterClipboardFormatW(WString("CanUploadToCloudClipboard"))
                val fmtExcludeMonitor = u32.RegisterClipboardFormatW(WString("ExcludeClipboardContentFromMonitorProcessing"))
                val zeroDword = byteArrayOf(0, 0, 0, 0)
                if (fmtExcludeHistory != 0) setClipboardBytes(u32, k32, fmtExcludeHistory, zeroDword)
                if (fmtExcludeCloud != 0) setClipboardBytes(u32, k32, fmtExcludeCloud, zeroDword)
                if (fmtExcludeMonitor != 0) setClipboardBytes(u32, k32, fmtExcludeMonitor, zeroDword)
                true
            } finally {
                u32.CloseClipboard()
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun setClipboardBytes(u32: WinUser32, k32: WinKernel32, format: Int, bytes: ByteArray) {
        val hMem = k32.GlobalAlloc(0x0002, bytes.size.toLong()) // GMEM_MOVEABLE
        if (hMem == null || hMem == Pointer.NULL) return
        val locked = k32.GlobalLock(hMem)
        if (locked != null && locked != Pointer.NULL) {
            try {
                locked.write(0, bytes, 0, bytes.size)
            } finally {
                k32.GlobalUnlock(hMem)
            }
            if (u32.SetClipboardData(format, hMem) == null) {
                k32.GlobalFree(hMem)
            }
        } else {
            k32.GlobalFree(hMem)
        }
    }

    private interface WinUser32 : StdCallLibrary {
        fun OpenClipboard(hWndNewOwner: Pointer?): Boolean
        fun EmptyClipboard(): Boolean
        fun CloseClipboard(): Boolean
        fun SetClipboardData(uFormat: Int, hMem: Pointer?): Pointer?
        fun RegisterClipboardFormatW(lpszFormat: WString): Int

        companion object {
            val INSTANCE: WinUser32 by lazy { Native.load("user32", WinUser32::class.java) }
        }
    }

    private interface WinKernel32 : StdCallLibrary {
        fun GlobalAlloc(uFlags: Int, dwBytes: Long): Pointer?
        fun GlobalLock(hMem: Pointer): Pointer?
        fun GlobalUnlock(hMem: Pointer): Boolean
        fun GlobalFree(hMem: Pointer): Pointer?

        companion object {
            val INSTANCE: WinKernel32 by lazy { Native.load("kernel32", WinKernel32::class.java) }
        }
    }
}
