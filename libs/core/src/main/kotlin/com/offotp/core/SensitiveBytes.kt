package com.offotp.core

import java.util.Arrays

/**
 * 密码学辅助工具：常量时间比较、敏感缓冲显式擦除、十六进制编解码。
 */
object CryptoUtils {
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or ((a[i].toInt() and 0xFF) xor (b[i].toInt() and 0xFF))
        }
        return diff == 0
    }

    fun constantTimeEqualsAscii(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].code xor b[i].code)
        }
        return diff == 0
    }

    fun wipe(vararg arrays: ByteArray?) {
        for (arr in arrays) {
            if (arr != null) Arrays.fill(arr, 0.toByte())
        }
    }

    fun wipe(chars: CharArray?) {
        if (chars != null) Arrays.fill(chars, '\u0000')
    }

    fun toHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            out.append(hexChars[v ushr 4])
            out.append(hexChars[v and 0x0F])
        }
        return out.toString()
    }

    fun fromHex(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Hex length must be even" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun concat(vararg arrays: ByteArray): ByteArray {
        var total = 0
        for (a in arrays) total += a.size
        val out = ByteArray(total)
        var pos = 0
        for (a in arrays) {
            System.arraycopy(a, 0, out, pos, a.size)
            pos += a.size
        }
        return out
    }
}

/**
 * 自动零化敏感字节容器。
 */
class SensitiveBytes(private val data: ByteArray) : AutoCloseable {
    fun copyBytes(): ByteArray = data.copyOf()
    internal fun borrow(): ByteArray = data
    val size: Int get() = data.size

    override fun close() {
        CryptoUtils.wipe(data)
    }
}
