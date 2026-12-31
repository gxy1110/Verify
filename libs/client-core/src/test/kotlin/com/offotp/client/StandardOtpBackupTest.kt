package com.offotp.client

import com.offotp.client.platform.PlatformBridge
import com.offotp.client.vault.TokenEntryKind
import com.offotp.client.vault.VaultRepository
import com.offotp.core.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Path

class StandardOtpBackupTest {

    private val fastProfile = VaultCrypto.KdfProfile(memoryKiB = 4096, iterations = 1, parallelism = 1)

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
    fun `vault v2 stores KOTP, standard TOTP, HOTP with counter increment, and survives restart + backup`(@TempDir dir1: Path, @TempDir dir2: Path) {
        val repo1 = VaultRepository(fakeBridge(dir1), fastProfile)
        assertTrue(repo1.tryAutoUnlockIfNoAppLock())

        val kotp = repo1.importSmart("kotp://v1?k=0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6&label=内网KOTP", nowUtcSec = 1797936000L)
        assertEquals(1, kotp.imported.size)
        assertEquals(TokenEntryKind.KOTP, kotp.imported[0].kind)

        val totp = repo1.importSmart("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30", nowUtcSec = 1797936001L)
        assertEquals(TokenEntryKind.STANDARD_TOTP, totp.imported[0].kind)

        val hotp = repo1.importStandardManual(
            type = StandardOtpType.HOTP,
            secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            issuer = "Corp",
            accountName = "ops",
            counter = 0L,
            nowUtcSec = 1797936002L
        )
        assertEquals(TokenEntryKind.STANDARD_HOTP, hotp.kind)
        assertEquals(1L, repo1.incrementHotpCounter(hotp.keyId))

        val backupBytes = repo1.exportEncryptedBackup("BackupPass#99".toCharArray())
        repo1.lockNow()

        // Reload persisted V2 vault
        val reopened = VaultRepository(fakeBridge(dir1), fastProfile)
        assertTrue(reopened.tryAutoUnlockIfNoAppLock())
        val entries = reopened.listEntries()
        assertEquals(3, entries.size)
        assertEquals(1L, entries.first { it.kind == TokenEntryKind.STANDARD_HOTP }.counter)

        // Restore backup to a fresh vault + dedup on second import
        val repo2 = VaultRepository(fakeBridge(dir2), fastProfile)
        assertTrue(repo2.tryAutoUnlockIfNoAppLock())
        val s1 = repo2.importEncryptedBackup(backupBytes, "BackupPass#99".toCharArray())
        assertEquals(3, s1.importedCount)
        assertEquals(0, s1.duplicateSkippedCount)
        val s2 = repo2.importEncryptedBackup(backupBytes, "BackupPass#99".toCharArray())
        assertEquals(0, s2.importedCount)
        assertEquals(3, s2.duplicateSkippedCount)
        reopened.incrementHotpCounter(hotp.keyId)
        val later = reopened.exportEncryptedBackup("BackupPass#99".toCharArray())
        repo2.importEncryptedBackup(later, "BackupPass#99".toCharArray())
        repo2.importEncryptedBackup(backupBytes, "BackupPass#99".toCharArray())
        assertEquals(2L, repo2.listEntries().first { it.keyId == hotp.keyId }.counter)
    }
}
