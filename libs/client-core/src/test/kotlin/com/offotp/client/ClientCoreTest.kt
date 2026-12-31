package com.offotp.client

import com.offotp.client.platform.PlatformBridge
import com.offotp.client.vault.VaultRepository
import com.offotp.core.*
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Path
import javax.net.ssl.SSLHandshakeException

class ClientCoreTest {

    private val fastProfile = VaultCrypto.KdfProfile(memoryKiB = 4096, iterations = 1, parallelism = 1)
    private val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"

    private fun fakeBridge(dir: Path) = object : PlatformBridge {
        override val platformName = "Test"
        override val supportsCameraQrScan = false
        override val supportsImageQrDecode = false
        override fun getAppDataDir(): Path = dir
        override fun copySensitiveToClipboard(text: String) {}
        override fun clearClipboardIfMatches(expected: String) {}
        override fun setScreenCaptureProtected(protected: Boolean) {}
        override fun restrictFilePermissions(path: Path) {}
    }

    @Test
    fun `vault persistence, dedup, app lock, and encrypted export-import round-trip`(@TempDir dir: Path, @TempDir dir2: Path) {
        val repo1 = VaultRepository(fakeBridge(dir), fastProfile)
        assertTrue(repo1.tryAutoUnlockIfNoAppLock())
        val added = repo1.importKey(keyA1, "生产运维", 1797936000L)
        assertEquals("XAEH-T2WW", added.fingerprint)

        // 重复导入拒绝
        val dup = assertThrows(OffOtpException::class.java) { repo1.importKey(keyA1, "重复", 1797936001L) }
        assertEquals(OffOtpErrorCode.DUPLICATE_KEY, dup.errorCode)

        // 设置应用锁口令
        repo1.enableOrChangeAppLock("MyVaultLock#99".toCharArray())
        val backupBytes = repo1.exportEncryptedBackup("ExportBackup#88".toCharArray())
        repo1.lockNow()

        // 重启重新加载 -> 必须处于锁定态，错误口令无法解锁，正确口令恢复全部数据
        val repo1Restart = VaultRepository(fakeBridge(dir), fastProfile)
        assertTrue(repo1Restart.isAppLockEnabled())
        assertFalse(repo1Restart.tryAutoUnlockIfNoAppLock())
        assertThrows(OffOtpException::class.java) { repo1Restart.unlockWithPassphrase("WrongLock".toCharArray()) }
        val entries = repo1Restart.unlockWithPassphrase("MyVaultLock#99".toCharArray())
        assertEquals(1, entries.size)
        assertEquals("生产运维", entries[0].label)

        // 换机导入加密备份 + 再次导入自动跳重
        val repo2 = VaultRepository(fakeBridge(dir2), fastProfile)
        assertTrue(repo2.tryAutoUnlockIfNoAppLock())
        val s1 = repo2.importEncryptedBackup(backupBytes, "ExportBackup#88".toCharArray())
        assertEquals(1, s1.importedCount)
        assertEquals(0, s1.duplicateSkippedCount)
        val s2 = repo2.importEncryptedBackup(backupBytes, "ExportBackup#88".toCharArray())
        assertEquals(0, s2.importedCount)
        assertEquals(1, s2.duplicateSkippedCount)
    }
}
