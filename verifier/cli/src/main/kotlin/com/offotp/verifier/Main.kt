package com.offotp.verifier

import com.offotp.core.*
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import kotlin.system.exitProcess

/**
 * 验证方全程离线参考命令行工具（otp-verify）。
 * 零网络库依赖；诊断与列表输出严格脱敏，永不泄露完整密钥或预期动态码。
 */
fun main(args: Array<String>) {
    val code = runCli(args)
    if (code != 0) exitProcess(code)
}

fun runCli(args: Array<String>): Int {
    if (args.isEmpty() || args[0] in setOf("-h", "--help", "help")) {
        printUsage()
        return 0
    }
    val cmd = args[0]
    val opts = parseOptions(args.drop(1))

    if (cmd == "self-test") {
        return runSelfTest()
    }

    val dbPath = Path.of(opts["--db"] ?: "verifier-ledger.sqlite")
    val pass = resolvePassphrase(opts)
    val nowUtc = opts["--now-utc"]?.toLongOrNull() ?: Instant.now().epochSecond

    return try {
        VerifierStore(dbPath, pass).use { store ->
            when (cmd) {
                "keygen" -> {
                    val label = opts["--label"] ?: "未命名密钥"
                    val holder = opts["--holder"] ?: ""
                    val tagBytes = opts["--issuer-tag"]?.let { CryptoUtils.fromHex(it) }
                    KeyPayload.generateV1(tagBytes).use { payload ->
                        val meta = store.registerKey(payload, label, holder, nowUtc)
                        val encoded = payload.toEncodedString()
                        val qrUri = payload.toOfflineQrUri(label)
                        println("=== OFFOTP-V1 离线密钥生成成功 ===")
                        println("标签 (Label)    : ${meta.label}")
                        println("持有人 (Holder) : ${meta.holder.ifEmpty { "-" }}")
                        println("短指纹 (FP)     : ${meta.fingerprint}")
                        println("内部 ID         : ${meta.keyId}")
                        println("发行方标签 (Tag): ${meta.issuerTagHex}")
                        println("完整密钥 (请线下安全交付，勿截屏/勿上传):")
                        println("  $encoded")
                        println("离线二维码 URI:")
                        println("  $qrUri")
                        opts["--out-qr"]?.let { png ->
                            QrAsciiRenderer.writePngQr(qrUri, Path.of(png))
                            println("离线二维码 PNG 已写入: $png")
                        }
                        if (opts.containsKey("--show-qr")) {
                            println("\n--- 终端离线二维码 ---")
                            println(QrAsciiRenderer.renderTerminalQr(qrUri))
                        }
                    }
                    0
                }

                "register" -> {
                    val rawKey = opts["--key"] ?: run {
                        System.err.println("错误: 缺少 --key 参数")
                        return 4
                    }
                    val parsed = KeyPayload.parseInputOrUri(rawKey)
                    val label = opts["--label"] ?: parsed.suggestedLabel ?: "外部导入密钥"
                    val holder = opts["--holder"] ?: ""
                    parsed.payload.use { payload ->
                        val meta = store.registerKey(payload, label, holder, nowUtc)
                        println("登记成功 | 标签=${meta.label} | 指纹=${meta.fingerprint} | ID=${meta.keyId}")
                    }
                    0
                }

                "verify" -> {
                    val id = opts["--id"] ?: run {
                        System.err.println("错误: 缺少 --id 参数（可传 key_id、短指纹或标签）")
                        return 4
                    }
                    val code = opts["--code"] ?: run {
                        System.err.println("错误: 缺少 --code 参数（6 位动态口令）")
                        return 4
                    }
                    val res = store.verifyCode(id, code, nowUtc)
                    println("验证结果: ${res.outcome.name}")
                    res.fingerprint?.let { println("密钥指纹: $it (标签=${res.label})") }
                    println("详情说明: ${res.message}")
                    if (res.clockAssessment.status != ReplayAndClockGuard.ClockStatus.OK) {
                        println("时钟告警: [${res.clockAssessment.status}] ${res.clockAssessment.message}")
                    }
                    when (res.outcome) {
                        VerifierStore.VerifyOutcomeCode.PASS -> 0
                        VerifierStore.VerifyOutcomeCode.REPLAY_REJECTED -> 2
                        VerifierStore.VerifyOutcomeCode.CLOCK_BLOCKED -> 3
                        else -> 1
                    }
                }

                "list" -> {
                    val items = store.listKeys()
                    if (items.isEmpty()) {
                        println("当前登记表为空。")
                    } else {
                        println("短指纹      | 状态    | 发行方标签 | 标签               | 最近验证 UTC")
                        println("------------+---------+------------+--------------------+-------------")
                        for (k in items) {
                            println("%-11s | %-7s | %-10s | %-18s | %s".format(
                                k.fingerprint,
                                k.status,
                                k.issuerTagHex,
                                k.label.take(18),
                                k.lastVerifiedUtc?.toString() ?: "-"
                            ))
                        }
                    }
                    0
                }

                "revoke" -> {
                    val id = opts["--id"] ?: run {
                        System.err.println("错误: 缺少 --id 参数")
                        return 4
                    }
                    val meta = store.revokeKey(id, nowUtc)
                    if (meta == null) {
                        System.err.println("未找到密钥: $id")
                        1
                    } else {
                        println("已吊销密钥: 指纹=${meta.fingerprint}, 标签=${meta.label}")
                        0
                    }
                }

                "diagnose" -> {
                    val report = store.diagnose(nowUtc)
                    println("=== 验证方离线脱敏诊断报告（零密钥泄露） ===")
                    println("当前 UTC 时间 : ${report.utcIso} (${report.utcNowSec})")
                    println("历史最高 UTC  : ${report.maxSeenUtcSec ?: "-"}")
                    println("时钟健康状态  : [${report.clockAssessment.status}] ${report.clockAssessment.message}")
                    println("有效登记密钥  : ${report.activeKeyCount} 枚 (已吊销: ${report.revokedKeyCount} 枚)")
                    println("最近命中偏移  : ${if (report.recentOffsets.isEmpty()) "无记录" else report.recentOffsets.joinToString(",")}")
                    println("审计事件总数  : ${report.recentAuditCount}")
                    if (report.clockAssessment.blocking) 3 else 0
                }

                "manifest-export" -> {
                    val outPath = Path.of(opts["--out"] ?: "public-manifest.json")
                    Files.writeString(outPath, store.exportPublicManifestJson(), StandardCharsets.UTF_8)
                    println("已导出脱敏查重清单（仅公开指纹与 key_id，不含密钥）: $outPath")
                    0
                }

                "manifest-check" -> {
                    val inPath = Path.of(opts["--in"] ?: run {
                        System.err.println("错误: 缺少 --in 参数")
                        return 4
                    })
                    val json = Files.readString(inPath, StandardCharsets.UTF_8)
                    val conflicts = store.checkManifestConflicts(json)
                    if (conflicts.isEmpty()) {
                        println("跨节点离线查重通过：未发现重复密钥或指纹冲突。")
                        0
                    } else {
                        println("发现 ${conflicts.size} 项冲突：")
                        conflicts.forEach { println("  - $it") }
                        4
                    }
                }

                "audit-sample" -> {
                    val count = opts["--count"]?.toIntOrNull() ?: 5
                    val samples = store.randomAuditSample(count)
                    println("=== 人工抽检样本（共 ${samples.size} 枚，请核对持有人设备短指纹） ===")
                    samples.forEachIndexed { idx, k ->
                        println("${idx + 1}. 指纹=${k.fingerprint} | 标签=${k.label} | 持有人=${k.holder.ifEmpty { "-" }} | 发行方=${k.issuerTagHex}")
                    }
                    0
                }

                "backup-export" -> {
                    val outPath = Path.of(opts["--out"] ?: "offotp-verifier-ledger-backup.json")
                    val backupPass = resolveBackupPassphrase(opts)
                    try {
                        val encJson = store.exportEncryptedBackupJson(backupPass)
                        outPath.parent?.let { Files.createDirectories(it) }
                        Files.writeString(outPath, encJson, StandardCharsets.UTF_8)
                        println("已导出验证方双端互通加密账本备份（兼容 verifier-web，PBKDF2-SHA256 + AES-256-GCM）: $outPath")
                    } finally {
                        CryptoUtils.wipe(backupPass)
                    }
                    0
                }

                "backup-import" -> {
                    val inPath = Path.of(opts["--in"] ?: run {
                        System.err.println("错误: 缺少 --in 参数")
                        return 4
                    })
                    val backupPass = resolveBackupPassphrase(opts)
                    try {
                        val encJson = Files.readString(inPath, StandardCharsets.UTF_8)
                        val summary = store.importEncryptedBackupJson(encJson, backupPass, nowUtc)
                        println("加密账本安全合并完成：新增 ${summary.added} 枚，安全升级（推进水位/同步吊销）${summary.updated} 枚，跳过无变化 ${summary.unchanged} 枚。")
                    } finally {
                        CryptoUtils.wipe(backupPass)
                    }
                    0
                }

                else -> {
                    System.err.println("未知命令: $cmd")
                    printUsage()
                    4
                }
            }
        }
    } catch (e: OffOtpException) {
        System.err.println("错误 [${e.errorCode.code}]: ${e.errorCode.userMessage}")
        4
    } catch (e: Exception) {
        System.err.println("执行失败: ${e.javaClass.simpleName}: ${e.message}")
        1
    }
}

private fun runSelfTest(): Int {
    val keyA1 = "0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6"
    val messyA1 = "O482 Oc2O aOrk 4csm 6mv3 eels 6Ork 4csm 6mv3 eels 6ldd jwh6"
    val keyA2 = "06NB-QK6X-XRRK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-611J-7GCW"
    val keyB1 = "0482-0C20-A2GV-5GYM-WQV0-E619-795N-RVBY-HY81-28HK-8JRT-7XZS"
    val keyV2 = "0882-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-60PR-JKYE"
    val checks = listOf(
        Triple(keyA1, 0L, "394840"),
        Triple(keyA1, 29L, "394840"),
        Triple(keyA1, 30L, "253887"),
        Triple(keyA1, 59L, "253887"),
        Triple(keyA1, 1797936240L, "007476"),
        Triple(messyA1, 1797936000L, "613498"),
        Triple(keyA2, 1797936000L, "238810"),
        Triple(keyB1, 1797936000L, "352631"),
        Triple(keyA1, 2147483647L, "558074"),
        Triple(keyA1, 4294967296L, "898945"),
        Triple(keyA1, 1797935970L, "168379"),
        Triple(keyA1, 1797936030L, "719924")
    )
    var ok = 0
    for ((k, ts, expected) in checks) {
        KeyPayload.parse(k).use { payload ->
            val got = OffOtpEngine.generate(payload, ts).code
            if (got != expected) {
                System.err.println("自检失败: ts=$ts expected=$expected got=$got")
                return 1
            }
            ok++
        }
    }
    KeyPayload.parse(keyV2, allowAnyVersion = true).use { payload ->
        val got = OffOtpEngine.generate(payload, 1797936000L).code
        if (got != "891024") {
            System.err.println("自检失败: v2 expected=891024 got=$got")
            return 1
        }
        ok++
    }
    println("OFFOTP-V1 离线自检通过：$ok / 13 组确定性测试向量全部一致。")
    return 0
}

private fun resolvePassphrase(opts: Map<String, String>): CharArray {
    opts["--passphrase"]?.let { return it.toCharArray() }
    val envName = opts["--passphrase-env"] ?: "OFFOTP_VERIFIER_PASS"
    System.getenv(envName)?.takeIf { it.isNotEmpty() }?.let { return it.toCharArray() }
    val console = System.console()
    if (console != null) {
        return console.readPassword("请输入验证方离线账本主口令: ") ?: CharArray(0)
    }
    throw IllegalArgumentException("非交互终端下请通过 --passphrase-env 或环境变量 OFFOTP_VERIFIER_PASS 提供账本口令")
}

private fun resolveBackupPassphrase(opts: Map<String, String>): CharArray {
    opts["--backup-pass"]?.let { return it.toCharArray() }
    val envName = opts["--backup-pass-env"] ?: "OFFOTP_BACKUP_PASS"
    System.getenv(envName)?.takeIf { it.isNotEmpty() }?.let { return it.toCharArray() }
    val console = System.console()
    if (console != null) {
        return console.readPassword("请输入独立加密备份口令（≥6位）: ") ?: CharArray(0)
    }
    throw IllegalArgumentException("非交互终端下请通过 --backup-pass-env 或环境变量 OFFOTP_BACKUP_PASS 提供备份口令")
}

private fun parseOptions(args: List<String>): Map<String, String> {
    val map = linkedMapOf<String, String>()
    var i = 0
    while (i < args.size) {
        val token = args[i]
        if (token.startsWith("--")) {
            if (i + 1 < args.size && !args[i + 1].startsWith("--")) {
                map[token] = args[i + 1]
                i += 2
            } else {
                map[token] = "true"
                i += 1
            }
        } else {
            i += 1
        }
    }
    return map
}

private fun printUsage() {
    println(
        """
        OFFOTP-V1 验证方离线参考工具 (otp-verify) — 全程零网络依赖

        子命令:
          keygen           --db <库路径> --label <标签> [--holder <持有人>] [--issuer-tag <10位Hex>] [--out-qr <png>] [--show-qr]
          register         --db <库路径> --key <密钥或offotp://v1 URI> [--label <标签>] [--holder <持有人>]
          verify           --db <库路径> --id <ID|短指纹|标签> --code <6位动态码>
          list             --db <库路径>
          revoke           --db <库路径> --id <ID|短指纹|标签>
          diagnose         --db <库路径>
          manifest-export  --db <库路径> --out <manifest.json>
          manifest-check   --db <库路径> --in <manifest.json>
          backup-export    --db <库路径> --out <backup.json> [--backup-pass-env <环境变量名>]
          backup-import    --db <库路径> --in <backup.json> [--backup-pass-env <环境变量名>]
          audit-sample     --db <库路径> [--count 5]
          self-test        运行内置 13 组确定性测试向量自检

        安全选项:
          默认通过交互隐藏输入或环境变量 OFFOTP_VERIFIER_PASS / OFFOTP_BACKUP_PASS 读取口令。
          backup-export / backup-import 与 verifier-web 100% 互通，导入执行严格单调防重放与吊销合并。
        """.trimIndent()
    )
}
