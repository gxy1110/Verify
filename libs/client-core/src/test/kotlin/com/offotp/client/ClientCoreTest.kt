package com.offotp.client

import com.offotp.client.platform.PlatformBridge
import com.offotp.client.vault.VaultRepository
import com.offotp.core.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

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

    @Test
    fun `GridLens handoff requires a matching KOTP label`() {
        val uri = "kotp://v1?k=$keyA1&label=GridLens%20%C2%B7%20A013FE58"
        val request = com.offotp.client.state.GridLensRequest.parse(uri)
        assertEquals("XAEH-T2WW", request?.fingerprint)
        assertEquals("GridLens · A013FE58", request?.label)
        assertNull(com.offotp.client.state.GridLensRequest.parse(uri.replace("GridLens", "untrusted")))
        assertNull(com.offotp.client.state.GridLensRequest.parse("https://invalid.local"))
    }

    @Test
    fun `universal PairingRequest parses kotp, offotp, and otpauth URIs while rejecting untrusted schemes`() {
        val kotp = com.offotp.client.state.PairingRequest.parse("kotp://v1?k=$keyA1&label=MyWebApp")
        assertNotNull(kotp)
        assertEquals("MyWebApp", kotp?.label)
        assertEquals("XAEH-T2WW", kotp?.checkCode)
        assertEquals(com.offotp.client.state.PairingKind.KOTP, kotp?.kind)

        val offotp = com.offotp.client.state.PairingRequest.parse("offotp://v1?k=$keyA1")
        assertNotNull(offotp)
        assertEquals("XAEH-T2WW", offotp?.checkCode)

        val totp = com.offotp.client.state.PairingRequest.parse(
            "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
        )
        assertNotNull(totp)
        assertEquals("GitHub (alice)", totp?.label)
        assertEquals(com.offotp.client.state.PairingKind.TOTP, totp?.kind)

        val hotp = com.offotp.client.state.PairingRequest.parse(
            "otpauth://hotp/Corp:ops?secret=JBSWY3DPEHPK3PXP&issuer=Corp&counter=5"
        )
        assertNotNull(hotp)
        assertEquals(com.offotp.client.state.PairingKind.HOTP, hotp?.kind)

        assertNull(com.offotp.client.state.PairingRequest.parse("https://example.com/phish"))
        assertNull(com.offotp.client.state.PairingRequest.parse("kotp://v1?k=INVALID"))
    }

    @Test
    fun `V1 encrypted backup imports and deduplicates`(@TempDir dir: Path) {
        val repo = VaultRepository(fakeBridge(dir), fastProfile)
        assertTrue(repo.tryAutoUnlockIfNoAppLock())
        val pass = "fixture-pass".toCharArray()
        val raw = "OFFOTP-ENTRIES-V1\nold\told\t00\t1\t1797936000\t$keyA1\tLegacy"
        val backup = VaultCrypto.encrypt(raw.toByteArray(), pass, fastProfile)
        assertEquals(1, repo.importEncryptedBackup(backup, pass).importedCount)
        assertEquals(1, repo.importEncryptedBackup(backup, pass).duplicateSkippedCount)
        assertEquals("Legacy", repo.listEntries().single().label)
    }

    @Test
    fun `missing key or vault does not replace existing data`(@TempDir dir: Path) {
        val repo = VaultRepository(fakeBridge(dir), fastProfile)
        repo.tryAutoUnlockIfNoAppLock()
        repo.importKey(keyA1, "fixture")
        repo.lockNow()
        val file = dir.resolve("vault.kotp")
        val backup = java.nio.file.Files.readAllBytes(file)
        java.nio.file.Files.move(file, dir.resolve("side"))
        assertThrows(IllegalStateException::class.java) {
            VaultRepository(fakeBridge(dir), fastProfile).tryAutoUnlockIfNoAppLock()
        }
        assertFalse(java.nio.file.Files.exists(file))
        java.nio.file.Files.move(dir.resolve("side"), file)
        java.nio.file.Files.write(dir.resolve(".local-device-key"), byteArrayOf(1))
        assertThrows(IllegalStateException::class.java) {
            VaultRepository(fakeBridge(dir), fastProfile).tryAutoUnlockIfNoAppLock()
        }
        assertArrayEquals(backup, java.nio.file.Files.readAllBytes(file))
    }
}
