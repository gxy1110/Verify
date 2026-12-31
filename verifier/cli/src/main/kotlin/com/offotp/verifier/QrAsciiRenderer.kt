package com.offotp.verifier

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.client.j2se.MatrixToImageWriter
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.nio.file.Path

/**
 * 纯离线二维码渲染器（ZXing 本地计算，零网络请求）。
 */
object QrAsciiRenderer {
    fun renderTerminalQr(content: String): String {
        val hints = mapOf(
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, hints)
        val sb = StringBuilder()
        var y = 0
        while (y < matrix.height) {
            for (x in 0 until matrix.width) {
                val top = matrix.get(x, y)
                val bottom = if (y + 1 < matrix.height) matrix.get(x, y + 1) else false
                sb.append(
                    when {
                        top && bottom -> '█'
                        top && !bottom -> '▀'
                        !top && bottom -> '▄'
                        else -> ' '
                    }
                )
            }
            sb.append('\n')
            y += 2
        }
        return sb.toString()
    }

    fun writePngQr(content: String, outputPath: Path, sizePx: Int = 360) {
        val hints = mapOf(
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        outputPath.parent?.toFile()?.mkdirs()
        MatrixToImageWriter.writeToPath(matrix, "PNG", outputPath)
    }
}
