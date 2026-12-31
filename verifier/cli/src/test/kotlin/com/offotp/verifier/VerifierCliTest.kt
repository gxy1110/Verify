package com.offotp.verifier

import com.offotp.core.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.file.Path

class VerifierCliTest {

    private val fastProfile = VaultCrypto.KdfProfile(memoryKiB = 4096, iterations = 1, parallelism = 1)

    @Test
    fun `register dedup, persistence across restart, monotonic replay rejection, and clock anomaly blocking`(@TempDir dir: Path) {
        val db = dir.resolve("ledger.sqlite")
        val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
        val t0 = 1797936000L // counter = 59931200, otp = 613498; t-30 -> 168379; t+30 -> 719924

        // 1. 首次登记与重复检测
        VerifierStore(db, "VerifierPass#1".toCharArray(), fastProfile).use { store ->
            KeyPayload.parse(keyA1).use { p ->
                val meta = store.registerKey(p, "内网运维", "张三", t0)
                assertEquals("XAEH-T2WW", meta.fingerprint)

                // 重复导入必须拒绝
                val dup = assertThrows(OffOtpException::class.java) {
                    store.registerKey(p, "重复标签", "李四", t0)
                }
                assertEquals(OffOtpErrorCode.DUPLICATE_KEY, dup.errorCode)
            }

            // 正常验证当前片 t0 -> PASS
            val r1 = store.verifyCode("XAEH-T2WW", "613498", t0, nowMonoSec = 100L)
            assertEquals(VerifierStore.VerifyOutcomeCode.PASS, r1.outcome)
            assertEquals(0, r1.offsetSteps)

            // 同时间片立刻重放 -> REPLAY_REJECTED
            val r2 = store.verifyCode("XAEH-T2WW", "613498", t0 + 5, nowMonoSec = 105L)
            assertEquals(VerifierStore.VerifyOutcomeCode.REPLAY_REJECTED, r2.outcome)

            // 回退验证更早时间片 t-30 -> 严格单调防重放拒绝
            val r3 = store.verifyCode("XAEH-T2WW", "168379", t0 + 6, nowMonoSec = 106L)
            assertEquals(VerifierStore.VerifyOutcomeCode.REPLAY_REJECTED, r3.outcome)
        }

        // 2. 重启重新打开数据库后，防重放状态与时钟水位必须持久化
        VerifierStore(db, "VerifierPass#1".toCharArray(), fastProfile).use { reopened ->
            val replayAfterRestart = reopened.verifyCode("XAEH-T2WW", "613498", t0 + 10, nowMonoSec = 110L)
            assertEquals(VerifierStore.VerifyOutcomeCode.REPLAY_REJECTED, replayAfterRestart.outcome)

            // 下一个时间片 (+1) 验证通过
            val nextOk = reopened.verifyCode("XAEH-T2WW", "719924", t0 + 12, nowMonoSec = 112L)
            assertEquals(VerifierStore.VerifyOutcomeCode.PASS, nextOk.outcome)
            assertEquals(1, nextOk.offsetSteps)

            // 模拟验证方主机时钟回拨 120 秒 -> CLOCK_BLOCKED（绝不静默放宽）
            val rollback = reopened.verifyCode("XAEH-T2WW", "719924", t0 - 120, nowMonoSec = 120L)
            assertEquals(VerifierStore.VerifyOutcomeCode.CLOCK_BLOCKED, rollback.outcome)
            assertEquals(ReplayAndClockGuard.ClockStatus.ERR_CLOCK_ROLLBACK, rollback.clockAssessment.status)

            // 脱敏清单导出不包含明文密钥
            val manifest = reopened.exportPublicManifestJson()
            assertTrue(manifest.contains("XAEH-T2WW"))
            assertFalse(manifest.contains("0482-0C20"))
            val conflicts = reopened.checkManifestConflicts(manifest)
            assertEquals(1, conflicts.size)
        }
    }

    @Test
    fun `cli self-test and redacted diagnose never leak secrets`(@TempDir dir: Path) {
        val outBuf = ByteArrayOutputStream()
        val oldOut = System.out
        try {
            System.setOut(PrintStream(outBuf))
            assertEquals(0, runCli(arrayOf("self-test")))
            val db = dir.resolve("cli.sqlite").toString()
            val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
            assertEquals(0, runCli(arrayOf("register", "--db", db, "--passphrase", "TestPass1", "--key", keyA1, "--label", "审计端", "--now-utc", "1797936000")))
            outBuf.reset()
            assertEquals(0, runCli(arrayOf("diagnose", "--db", db, "--passphrase", "TestPass1", "--now-utc", "1797936005")))
            val diagText = outBuf.toString()
            assertTrue(diagText.contains("有效登记密钥"))
            assertFalse(diagText.contains("0482-0C20"), "Diagnose must NEVER contain secret key")
            assertFalse(diagText.contains("613498"), "Diagnose must NEVER contain OTP code")
        } finally {
            System.setOut(oldOut)
        }
    }

    @Test
    fun `manifest check parses multiline pretty JSON from verifier-web and rejects invalid schema`(@TempDir dir: Path) {
        val db = dir.resolve("manifest.sqlite")
        val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
        val t0 = 1797936000L

        VerifierStore(db, "VerifierPass#1".toCharArray(), fastProfile).use { store ->
            KeyPayload.parse(keyA1).use { p ->
                store.registerKey(p, "内网运维", "张三", t0)
            }

            // 模拟 verifier-web 导出的多行缩进 JSON（且字段顺序不同于 CLI）
            val webPrettyManifest = """
                {
                  "schema": "OFFOTP-PUBLIC-MANIFEST-V1",
                  "exportedAtUtc": 1797936100,
                  "entries": [
                    {
                      "label": "网页端导出条目",
                      "status": "ACTIVE",
                      "fingerprint": "XAEH-T2WW",
                      "key_id": "ea9d1d0b9c50a1e7c94af5f5e83a08a3",
                      "issuer_tag": "0410181020",
                      "version": 1
                    },
                    {
                      "key_id": "11112222333344445555666677778888",
                      "fingerprint": "XAEH-T2WW",
                      "label": "碰撞测试"
                    }
                  ]
                }
            """.trimIndent()

            val conflicts = store.checkManifestConflicts(webPrettyManifest)
            assertEquals(2, conflicts.size)
            assertTrue(conflicts[0].contains("重复密钥"))
            assertTrue(conflicts[1].contains("短指纹碰撞告警"))

            // 非法 schema / 畸形 JSON 必须报错，绝不静默返回 0 冲突
            assertThrows(IllegalArgumentException::class.java) {
                store.checkManifestConflicts("""{"schema":"WRONG-SCHEMA","entries":[]}""")
            }
            assertThrows(IllegalArgumentException::class.java) {
                store.checkManifestConflicts("""not valid json""")
            }
        }
    }

    @Test
    fun `cli encrypted backup export-import performs strict monotonic merge for replay counter and revocation`(@TempDir dir: Path) {
        val dbSource = dir.resolve("src.sqlite")
        val dbTarget = dir.resolve("dst.sqlite")
        val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
        val keyB1 = "0482-0C20-A2GV-5GYM-WQV0-E619-795N-RVBY-HY81-28HK-8JRT-7XZS"
        val t0 = 1797936000L // counter 59931200, A1 -> 613498; t+30 -> 719924

        // 源验证机：A1 已消费到 t+30 且 B1 已吊销
        val backupJson: String
        VerifierStore(dbSource, "SrcPass#1".toCharArray(), fastProfile).use { src ->
            KeyPayload.parse(keyA1).use { src.registerKey(it, "运维A1", "张三", t0) }
            KeyPayload.parse(keyB1).use { src.registerKey(it, "财务B1", "李四", t0) }
            assertEquals(VerifierStore.VerifyOutcomeCode.PASS, src.verifyCode("XAEH-T2WW", "719924", t0 + 12, nowMonoSec = 100L).outcome)
            src.revokeKey("BGTT-GB5T", t0 + 15)
            backupJson = src.exportEncryptedBackupJson("SharedBackup#2026".toCharArray(), iterations = 100_000)
        }
        assertFalse(backupJson.contains("0482-0C20"))

        // 目标验证机：已有旧状态 A1（仅消费到 t0）且尚未登记 B1，同时另有一个本地已吊销状态不被 ACTIVE 备份覆盖
        VerifierStore(dbTarget, "DstPass#1".toCharArray(), fastProfile).use { dst ->
            KeyPayload.parse(keyA1).use { dst.registerKey(it, "旧运维A1", "张三", t0) }
            assertEquals(VerifierStore.VerifyOutcomeCode.PASS, dst.verifyCode("XAEH-T2WW", "613498", t0, nowMonoSec = 50L).outcome)

            val summary1 = dst.importEncryptedBackupJson(backupJson, "SharedBackup#2026".toCharArray(), t0 + 20)
            assertEquals(1, summary1.added)     // 新增 B1
            assertEquals(1, summary1.updated)   // A1 推进水位到 counter+1
            assertEquals(0, summary1.unchanged)

            // 验证 A1 水位已被单调推进，不能重放 t+30 的 719924
            val replayCheck = dst.verifyCode("XAEH-T2WW", "719924", t0 + 25, nowMonoSec = 75L)
            assertEquals(VerifierStore.VerifyOutcomeCode.REPLAY_REJECTED, replayCheck.outcome)

            // 验证 B1 吊销状态已同步
            val revokedCheck = dst.verifyCode("BGTT-GB5T", "352631", t0 + 25, nowMonoSec = 75L)
            assertEquals(VerifierStore.VerifyOutcomeCode.KEY_REVOKED, revokedCheck.outcome)

            // 再次导入同一备份 -> 全部 unchanged
            val summary2 = dst.importEncryptedBackupJson(backupJson, "SharedBackup#2026".toCharArray(), t0 + 30)
            assertEquals(0, summary2.added)
            assertEquals(0, summary2.updated)
            assertEquals(2, summary2.unchanged)

            // 本地吊销 A1 后，再导入一份 A1=ACTIVE 的备份，不得复活 A1
            dst.revokeKey("XAEH-T2WW", t0 + 35)
            val summary3 = dst.importEncryptedBackupJson(backupJson, "SharedBackup#2026".toCharArray(), t0 + 40)
            assertEquals(0, summary3.updated)
            assertEquals("REVOKED", dst.findBySelector("XAEH-T2WW")?.status)
        }
    }
}
