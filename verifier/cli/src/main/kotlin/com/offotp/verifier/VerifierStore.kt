package com.offotp.verifier

import com.offotp.core.*
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.sql.Connection
import java.sql.DriverManager
import java.time.Instant

/**
 * 验证方离线持久化登记与防重放账本（SQLite WAL）。
 * - 密钥密文落盘（Argon2id + AES-256-GCM）
 * - 重复密钥在 key_id 主键与导入前双向拦截
 * - BEGIN IMMEDIATE 原子事务防止窗口内重放
 * - 时钟高水位与连续偏移监控，绝不静默放宽窗口
 */
class VerifierStore(
    private val dbPath: Path,
    private val masterPassphrase: CharArray,
    private val kdfProfile: VaultCrypto.KdfProfile = VaultCrypto.MOBILE_BALANCED_PROFILE
) : AutoCloseable {

    data class KeyRecordMeta(
        val keyId: String,
        val version: Int,
        val issuerTagHex: String,
        val fingerprint: String,
        val label: String,
        val holder: String,
        val status: String,
        val createdUtc: Long,
        val lastAcceptedCounter: Long?,
        val lastVerifiedUtc: Long?
    )

    enum class VerifyOutcomeCode {
        PASS,
        INVALID_CODE,
        REPLAY_REJECTED,
        KEY_NOT_FOUND,
        KEY_REVOKED,
        CLOCK_BLOCKED
    }

    data class VerifyResult(
        val outcome: VerifyOutcomeCode,
        val keyId: String?,
        val fingerprint: String?,
        val label: String?,
        val offsetSteps: Int?,
        val matchedCounter: Long?,
        val clockAssessment: ReplayAndClockGuard.ClockAssessment,
        val message: String
    )

    data class DiagnosticReport(
        val utcNowSec: Long,
        val utcIso: String,
        val clockAssessment: ReplayAndClockGuard.ClockAssessment,
        val maxSeenUtcSec: Long?,
        val activeKeyCount: Int,
        val revokedKeyCount: Int,
        val recentOffsets: List<Int>,
        val recentAuditCount: Int
    )

    data class BackupImportSummary(
        val added: Int,
        val updated: Int,
        val unchanged: Int
    )

    private val conn: Connection
    private val localPepper: ByteArray

    init {
        dbPath.parent?.let { Files.createDirectories(it) }
        val existed = Files.exists(dbPath)
        val sqliteCfg = org.sqlite.SQLiteConfig().apply {
            setTransactionMode(org.sqlite.SQLiteConfig.TransactionMode.IMMEDIATE)
            setBusyTimeout(5000)
        }
        conn = DriverManager.getConnection("jdbc:sqlite:${dbPath.toAbsolutePath()}", sqliteCfg.toProperties())
        if (!existed) {
            trySetOwnerOnlyPermissions(dbPath)
        }
        conn.createStatement().use { st ->
            st.execute("PRAGMA journal_mode=WAL;")
            st.execute("PRAGMA synchronous=FULL;")
            st.execute("PRAGMA foreign_keys=ON;")
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                """.trimIndent()
            )
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS keys (
                    key_id TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    issuer_tag_hex TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    label TEXT NOT NULL,
                    holder TEXT NOT NULL,
                    encrypted_key BLOB NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_utc INTEGER NOT NULL,
                    last_accepted_counter INTEGER,
                    last_otp_digest TEXT,
                    last_verified_utc INTEGER
                );
                """.trimIndent()
            )
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_utc INTEGER NOT NULL,
                    key_id TEXT,
                    fingerprint TEXT,
                    action TEXT NOT NULL,
                    result TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                """.trimIndent()
            )
        }
        localPepper = loadOrCreatePepper()
    }

    private fun trySetOwnerOnlyPermissions(path: Path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        } catch (_: UnsupportedOperationException) {
            // Windows NTFS skips POSIX chmod cleanly
        } catch (_: Exception) {
        }
    }

    private fun loadOrCreatePepper(): ByteArray {
        val existing = getMeta("local_pepper_hex")
        if (existing != null) return CryptoUtils.fromHex(existing)
        val bytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        setMeta("local_pepper_hex", CryptoUtils.toHex(bytes))
        return bytes
    }

    private fun getMeta(key: String): String? {
        conn.prepareStatement("SELECT v FROM meta WHERE k = ?").use { ps ->
            ps.setString(1, key)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getString(1) else null
            }
        }
    }

    private fun setMeta(key: String, value: String) {
        conn.prepareStatement("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").use { ps ->
            ps.setString(1, key)
            ps.setString(2, value)
            ps.executeUpdate()
        }
    }

    private fun parseOffsets(raw: String?): MutableList<Int> {
        if (raw.isNullOrBlank()) return mutableListOf()
        return raw.split(',').mapNotNull { it.trim().toIntOrNull() }.toMutableList()
    }

    /** 离线登记新密钥（自动查重，重复直接抛 DUPLICATE_KEY） */
    fun registerKey(
        payload: KeyPayload,
        label: String,
        holder: String = "",
        nowUtcSec: Long = Instant.now().epochSecond
    ): KeyRecordMeta {
        val cleanLabel = label.trim().ifEmpty { "未命名密钥" }.take(OffOtpSpec.MAX_LABEL_LENGTH)
        val cleanHolder = holder.trim().take(64)

        val existing = findBySelector(payload.keyId)
        if (existing != null) {
            writeAudit(nowUtcSec, payload.keyId, payload.fingerprint, "REGISTER", "DUPLICATE", "拒绝重复登记已存在密钥")
            throw OffOtpException(OffOtpErrorCode.DUPLICATE_KEY)
        }

        val plainKeyBytes = payload.toEncodedString().toByteArray(StandardCharsets.UTF_8)
        val encryptedBlob = try {
            VaultCrypto.encrypt(plainKeyBytes, masterPassphrase, kdfProfile)
        } finally {
            CryptoUtils.wipe(plainKeyBytes)
        }

        conn.prepareStatement(
            """
            INSERT INTO keys(key_id, version, issuer_tag_hex, fingerprint, label, holder, encrypted_key, status, created_utc)
            VALUES(?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
            """.trimIndent()
        ).use { ps ->
            ps.setString(1, payload.keyId)
            ps.setInt(2, payload.version.toInt() and 0xFF)
            ps.setString(3, payload.issuerTagHex())
            ps.setString(4, payload.fingerprint)
            ps.setString(5, cleanLabel)
            ps.setString(6, cleanHolder)
            ps.setBytes(7, encryptedBlob)
            ps.setLong(8, nowUtcSec)
            ps.executeUpdate()
        }

        val maxSeen = getMeta("max_seen_utc")?.toLongOrNull()
        if (maxSeen == null || nowUtcSec > maxSeen) {
            setMeta("max_seen_utc", nowUtcSec.toString())
        }
        writeAudit(nowUtcSec, payload.keyId, payload.fingerprint, "REGISTER", "OK", "登记标签=$cleanLabel")
        return findBySelector(payload.keyId)!!
    }

    /** 离线验证 6 位动态口令（含时钟异常检查 + 常量时间 ±1 窗口 + 事务原子防重放） */
    fun verifyCode(
        selector: String,
        otpCode: String,
        nowUtcSec: Long = Instant.now().epochSecond,
        nowMonoSec: Long? = System.nanoTime() / 1_000_000_000L
    ): VerifyResult {
        conn.autoCommit = false
        try {
            val maxSeenUtc = getMeta("max_seen_utc")?.toLongOrNull()
            val lastCheckUtc = getMeta("last_check_utc")?.toLongOrNull()
            val lastCheckMono = getMeta("last_check_mono")?.toLongOrNull()
            val recentOffsets = parseOffsets(getMeta("recent_offsets"))

            val clockAssessment = ReplayAndClockGuard.assessVerifierClock(
                currentUtcSec = nowUtcSec,
                maxSeenUtcSec = maxSeenUtc,
                lastCheckUtcSec = lastCheckUtc,
                lastCheckMonoSec = lastCheckMono,
                currentMonoSec = nowMonoSec,
                recentOffsets = recentOffsets
            )
            if (clockAssessment.blocking) {
                writeAudit(nowUtcSec, null, null, "VERIFY", "CLOCK_BLOCKED", clockAssessment.status.name)
                conn.commit()
                return VerifyResult(
                    outcome = VerifyOutcomeCode.CLOCK_BLOCKED,
                    keyId = null,
                    fingerprint = null,
                    label = null,
                    offsetSteps = null,
                    matchedCounter = null,
                    clockAssessment = clockAssessment,
                    message = clockAssessment.message
                )
            }

            val row = loadEncryptedRow(selector)
            if (row == null) {
                writeAudit(nowUtcSec, null, null, "VERIFY", "NOT_FOUND", "未找到对应密钥记录")
                conn.commit()
                return VerifyResult(
                    outcome = VerifyOutcomeCode.KEY_NOT_FOUND,
                    keyId = null,
                    fingerprint = null,
                    label = null,
                    offsetSteps = null,
                    matchedCounter = null,
                    clockAssessment = clockAssessment,
                    message = "未找到匹配的登记密钥（支持按 key_id、短指纹或标签查询）。"
                )
            }

            if (row.meta.status != "ACTIVE") {
                writeAudit(nowUtcSec, row.meta.keyId, row.meta.fingerprint, "VERIFY", "REVOKED", "密钥已吊销")
                conn.commit()
                return VerifyResult(
                    outcome = VerifyOutcomeCode.KEY_REVOKED,
                    keyId = row.meta.keyId,
                    fingerprint = row.meta.fingerprint,
                    label = row.meta.label,
                    offsetSteps = null,
                    matchedCounter = null,
                    clockAssessment = clockAssessment,
                    message = "密钥 [${row.meta.fingerprint}] 已被吊销，拒绝验证。"
                )
            }

            val plainBytes = VaultCrypto.decrypt(row.encryptedBlob, masterPassphrase)
            val keyStr = String(plainBytes, StandardCharsets.UTF_8)
            CryptoUtils.wipe(plainBytes)

            val match = KeyPayload.parse(keyStr).use { keyPayload ->
                OffOtpEngine.verifyWindow(keyPayload, otpCode, nowUtcSec)
            }

            // 更新时钟观察水位（即使口令不匹配，当前合理时间仍推进）
            if (maxSeenUtc == null || nowUtcSec > maxSeenUtc) {
                setMeta("max_seen_utc", nowUtcSec.toString())
            }
            setMeta("last_check_utc", nowUtcSec.toString())
            if (nowMonoSec != null) {
                setMeta("last_check_mono", nowMonoSec.toString())
            }

            val matchedCounter = match.matchedCounter
            val offsetSteps = match.offsetSteps
            if (!match.matched || matchedCounter == null || offsetSteps == null) {
                writeAudit(nowUtcSec, row.meta.keyId, row.meta.fingerprint, "VERIFY", "FAIL", "动态码不匹配或超出±1窗口")
                conn.commit()
                return VerifyResult(
                    outcome = VerifyOutcomeCode.INVALID_CODE,
                    keyId = row.meta.keyId,
                    fingerprint = row.meta.fingerprint,
                    label = row.meta.label,
                    offsetSteps = null,
                    matchedCounter = null,
                    clockAssessment = clockAssessment,
                    message = "验证失败：动态口令无效或已过期（不在 ±1 时间片内）。"
                )
            }

            if (ReplayAndClockGuard.isReplay(row.meta.lastAcceptedCounter, matchedCounter)) {
                writeAudit(
                    nowUtcSec,
                    row.meta.keyId,
                    row.meta.fingerprint,
                    "VERIFY",
                    "REPLAY_BLOCKED",
                    "matched=$matchedCounter <= last=${row.meta.lastAcceptedCounter}"
                )
                conn.commit()
                return VerifyResult(
                    outcome = VerifyOutcomeCode.REPLAY_REJECTED,
                    keyId = row.meta.keyId,
                    fingerprint = row.meta.fingerprint,
                    label = row.meta.label,
                    offsetSteps = offsetSteps,
                    matchedCounter = matchedCounter,
                    clockAssessment = clockAssessment,
                    message = "验证拒绝：检测到重放攻击或旧时间片复用（时间片 $matchedCounter <= 已消费水位 ${row.meta.lastAcceptedCounter}）。"
                )
            }

            val digest = ReplayAndClockGuard.computeConsumedOtpDigest(
                localPepper,
                row.meta.keyId,
                matchedCounter,
                otpCode.trim()
            )
            conn.prepareStatement(
                "UPDATE keys SET last_accepted_counter = ?, last_otp_digest = ?, last_verified_utc = ? WHERE key_id = ?"
            ).use { ps ->
                ps.setLong(1, matchedCounter)
                ps.setString(2, digest)
                ps.setLong(3, nowUtcSec)
                ps.setString(4, row.meta.keyId)
                ps.executeUpdate()
            }

            recentOffsets.add(offsetSteps)
            while (recentOffsets.size > 20) recentOffsets.removeAt(0)
            setMeta("recent_offsets", recentOffsets.joinToString(","))

            val postClockAssessment = ReplayAndClockGuard.assessVerifierClock(
                currentUtcSec = nowUtcSec,
                maxSeenUtcSec = maxOf(maxSeenUtc ?: nowUtcSec, nowUtcSec),
                recentOffsets = recentOffsets
            )
            writeAudit(
                nowUtcSec,
                row.meta.keyId,
                row.meta.fingerprint,
                "VERIFY",
                "PASS",
                "offset=$offsetSteps, counter=$matchedCounter"
            )
            conn.commit()
            return VerifyResult(
                outcome = VerifyOutcomeCode.PASS,
                keyId = row.meta.keyId,
                fingerprint = row.meta.fingerprint,
                label = row.meta.label,
                offsetSteps = offsetSteps,
                matchedCounter = matchedCounter,
                clockAssessment = postClockAssessment,
                message = "验证通过（命中偏移 $offsetSteps，时间片 $matchedCounter）。"
            )
        } catch (t: Throwable) {
            try { conn.rollback() } catch (_: Exception) {}
            throw t
        } finally {
            conn.autoCommit = true
        }
    }

    fun revokeKey(selector: String, nowUtcSec: Long = Instant.now().epochSecond): KeyRecordMeta? {
        val meta = findBySelector(selector) ?: return null
        conn.prepareStatement("UPDATE keys SET status = 'REVOKED' WHERE key_id = ?").use { ps ->
            ps.setString(1, meta.keyId)
            ps.executeUpdate()
        }
        writeAudit(nowUtcSec, meta.keyId, meta.fingerprint, "REVOKE", "OK", "管理员手动吊销")
        return findBySelector(meta.keyId)
    }

    fun listKeys(): List<KeyRecordMeta> {
        val out = mutableListOf<KeyRecordMeta>()
        conn.prepareStatement(
            "SELECT key_id, version, issuer_tag_hex, fingerprint, label, holder, status, created_utc, last_accepted_counter, last_verified_utc FROM keys ORDER BY created_utc DESC"
        ).use { ps ->
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    out.add(readMeta(rs))
                }
            }
        }
        return out
    }

    fun findBySelector(selector: String): KeyRecordMeta? {
        val clean = selector.trim()
        val fpNorm = clean.uppercase()
        conn.prepareStatement(
            """
            SELECT key_id, version, issuer_tag_hex, fingerprint, label, holder, status, created_utc, last_accepted_counter, last_verified_utc
            FROM keys
            WHERE key_id = ? OR UPPER(fingerprint) = ? OR label = ?
            LIMIT 1
            """.trimIndent()
        ).use { ps ->
            ps.setString(1, clean)
            ps.setString(2, fpNorm)
            ps.setString(3, clean)
            ps.executeQuery().use { rs ->
                return if (rs.next()) readMeta(rs) else null
            }
        }
    }

    fun diagnose(nowUtcSec: Long = Instant.now().epochSecond): DiagnosticReport {
        val maxSeen = getMeta("max_seen_utc")?.toLongOrNull()
        val recentOffsets = parseOffsets(getMeta("recent_offsets"))
        val assessment = ReplayAndClockGuard.assessVerifierClock(
            currentUtcSec = nowUtcSec,
            maxSeenUtcSec = maxSeen,
            recentOffsets = recentOffsets
        )
        val keys = listKeys()
        val auditCount = conn.createStatement().use { st ->
            st.executeQuery("SELECT COUNT(*) FROM audit_log").use { rs ->
                if (rs.next()) rs.getInt(1) else 0
            }
        }
        return DiagnosticReport(
            utcNowSec = nowUtcSec,
            utcIso = Instant.ofEpochSecond(nowUtcSec).toString(),
            clockAssessment = assessment,
            maxSeenUtcSec = maxSeen,
            activeKeyCount = keys.count { it.status == "ACTIVE" },
            revokedKeyCount = keys.count { it.status != "ACTIVE" },
            recentOffsets = recentOffsets,
            recentAuditCount = auditCount
        )
    }

    /** 导出脱敏公开清单（用于多台离线验证机交叉查重，绝对不含密钥） */
    fun exportPublicManifestJson(nowUtcSec: Long = Instant.now().epochSecond): String {
        val entries = listKeys().map { k ->
            linkedMapOf<String, Any?>(
                "key_id" to k.keyId,
                "fingerprint" to k.fingerprint,
                "issuer_tag" to k.issuerTagHex,
                "version" to k.version,
                "label" to k.label,
                "status" to k.status
            )
        }
        val doc = linkedMapOf<String, Any?>(
            "schema" to "OFFOTP-PUBLIC-MANIFEST-V1",
            "exportedAtUtc" to nowUtcSec,
            "entries" to entries
        )
        return SimpleJson.stringify(doc, indent = 2) + "\n"
    }

    /** 与外部脱敏清单交叉检测冲突 key_id 或相同短指纹（兼容单行/多行任意有效 JSON 格式） */
    fun checkManifestConflicts(manifestJson: String): List<String> {
        val root = try {
            SimpleJson.parseObject(manifestJson)
        } catch (e: Exception) {
            throw IllegalArgumentException("公开清单 JSON 解析失败: ${e.message}")
        }
        if (root["schema"] != "OFFOTP-PUBLIC-MANIFEST-V1") {
            throw IllegalArgumentException("不支持的公开清单格式（缺少或错误的 schema: ${root["schema"]}）")
        }
        val rawEntries = root["entries"] as? List<*>
            ?: throw IllegalArgumentException("公开清单缺少合法的 entries 数组")

        val localById = listKeys().associateBy { it.keyId }
        val localByFp = listKeys().associateBy { it.fingerprint }
        val conflicts = mutableListOf<String>()

        for ((idx, item) in rawEntries.withIndex()) {
            val obj = item as? Map<*, *>
                ?: throw IllegalArgumentException("公开清单第 ${idx + 1} 项不是合法对象")
            val id = (obj["key_id"] as? String)?.trim().orEmpty()
            val fp = (obj["fingerprint"] as? String)?.trim()?.uppercase().orEmpty()
            if (id.isEmpty()) {
                throw IllegalArgumentException("公开清单第 ${idx + 1} 项缺少 key_id")
            }
            if (localById.containsKey(id)) {
                val hit = localById[id]!!
                conflicts.add("重复密钥 key_id=$id (指纹=${hit.fingerprint}, 本地标签=${hit.label})")
            } else if (fp.isNotEmpty() && localByFp.containsKey(fp)) {
                val hit = localByFp[fp]!!
                conflicts.add("短指纹碰撞告警 fp=$fp (本地 key_id=${hit.keyId} vs 外部 key_id=$id)")
            }
        }
        return conflicts
    }

    /**
     * 导出验证方双端互通加密账本（PBKDF2-SHA256 + AES-256-GCM + AAD，与 verifier-web 100% 互通）。
     */
    fun exportEncryptedBackupJson(
        exportPassphrase: CharArray,
        iterations: Int = VerifierLedgerCrypto.DEFAULT_ITERATIONS
    ): String {
        val entries = mutableListOf<Map<String, Any?>>()
        conn.prepareStatement(
            """
            SELECT key_id, version, issuer_tag_hex, fingerprint, label, holder, encrypted_key, status,
                   created_utc, last_accepted_counter, last_otp_digest, last_verified_utc
            FROM keys
            ORDER BY created_utc DESC
            """.trimIndent()
        ).use { ps ->
            ps.executeQuery().use { rs ->
                while (rs.next()) {
                    val encBlob = rs.getBytes("encrypted_key")
                    val plainBytes = VaultCrypto.decrypt(encBlob, masterPassphrase)
                    val encodedKey = try {
                        String(plainBytes, StandardCharsets.UTF_8)
                    } finally {
                        CryptoUtils.wipe(plainBytes)
                    }
                    val lastCounter = rs.getObject("last_accepted_counter")?.let { (it as Number).toLong() }
                    val lastVerified = rs.getObject("last_verified_utc")?.let { (it as Number).toLong() }
                    entries.add(
                        linkedMapOf(
                            "keyId" to rs.getString("key_id"),
                            "version" to rs.getInt("version"),
                            "issuerTagHex" to rs.getString("issuer_tag_hex"),
                            "fingerprint" to rs.getString("fingerprint"),
                            "label" to rs.getString("label"),
                            "holder" to rs.getString("holder"),
                            "encodedKey" to encodedKey,
                            "status" to rs.getString("status"),
                            "createdUtc" to rs.getLong("created_utc"),
                            "lastAcceptedCounter" to lastCounter,
                            "lastOtpDigest" to rs.getString("last_otp_digest"),
                            "lastVerifiedUtc" to lastVerified
                        )
                    )
                }
            }
        }
        val ledgerObj = linkedMapOf<String, Any?>(
            "schema" to VerifierLedgerCrypto.LEDGER_SCHEMA,
            "localPepperHex" to CryptoUtils.toHex(localPepper),
            "maxSeenUtcSec" to getMeta("max_seen_utc")?.toLongOrNull(),
            "lastCheckUtcSec" to getMeta("last_check_utc")?.toLongOrNull(),
            "lastCheckMonoSec" to null,
            "recentOffsets" to parseOffsets(getMeta("recent_offsets")),
            "entries" to entries,
            "auditLog" to emptyList<Any>()
        )
        return VerifierLedgerCrypto.encryptLedgerJson(ledgerObj, exportPassphrase, iterations)
    }

    /**
     * 导入验证方双端互通加密账本，并执行严格单调安全合并：
     * - 新增本地不存在的 key_id（先严格校验密码学格式，再用本地主口令 Argon2id 重加密落盘）
     * - 重复 key_id 不重复插入，但单调推进 last_accepted_counter = max(本地, 备份)，
     *   任意一方为 REVOKED 则合并为 REVOKED，全局 max_seen_utc 取较大值。
     */
    fun importEncryptedBackupJson(
        envelopeJson: String,
        exportPassphrase: CharArray,
        nowUtcSec: Long = Instant.now().epochSecond
    ): BackupImportSummary {
        val incoming = VerifierLedgerCrypto.decryptLedgerJson(envelopeJson, exportPassphrase)
        val rawEntries = incoming["entries"] as? List<*>
            ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)

        var added = 0
        var updated = 0
        var unchanged = 0

        conn.autoCommit = false
        try {
            for (item in rawEntries) {
                val obj = item as? Map<*, *> ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
                val encodedKey = obj["encodedKey"] as? String
                    ?: throw OffOtpException(OffOtpErrorCode.VAULT_FORMAT_INVALID)
                val incomingStatus = if (obj["status"] == "REVOKED") "REVOKED" else "ACTIVE"
                val incomingCounter = (obj["lastAcceptedCounter"] as? Number)?.toLong()
                val incomingDigest = obj["lastOtpDigest"] as? String
                val incomingVerifiedUtc = (obj["lastVerifiedUtc"] as? Number)?.toLong()
                val incomingCreatedUtc = (obj["createdUtc"] as? Number)?.toLong() ?: nowUtcSec
                val incomingLabel = (obj["label"] as? String)?.trim()?.ifEmpty { "导入密钥" }
                    ?.take(OffOtpSpec.MAX_LABEL_LENGTH) ?: "导入密钥"
                val incomingHolder = (obj["holder"] as? String)?.trim()?.take(64) ?: ""

                KeyPayload.parse(encodedKey).use { payload ->
                    val existing = findBySelector(payload.keyId)
                    if (existing == null) {
                        val plainKeyBytes = payload.toEncodedString().toByteArray(StandardCharsets.UTF_8)
                        val encryptedBlob = try {
                            VaultCrypto.encrypt(plainKeyBytes, masterPassphrase, kdfProfile)
                        } finally {
                            CryptoUtils.wipe(plainKeyBytes)
                        }
                        conn.prepareStatement(
                            """
                            INSERT INTO keys(
                                key_id, version, issuer_tag_hex, fingerprint, label, holder,
                                encrypted_key, status, created_utc, last_accepted_counter, last_otp_digest, last_verified_utc
                            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """.trimIndent()
                        ).use { ps ->
                            ps.setString(1, payload.keyId)
                            ps.setInt(2, payload.version.toInt() and 0xFF)
                            ps.setString(3, payload.issuerTagHex())
                            ps.setString(4, payload.fingerprint)
                            ps.setString(5, incomingLabel)
                            ps.setString(6, incomingHolder)
                            ps.setBytes(7, encryptedBlob)
                            ps.setString(8, incomingStatus)
                            ps.setLong(9, incomingCreatedUtc)
                            if (incomingCounter != null) ps.setLong(10, incomingCounter) else ps.setNull(10, java.sql.Types.BIGINT)
                            if (incomingDigest != null) ps.setString(11, incomingDigest) else ps.setNull(11, java.sql.Types.VARCHAR)
                            if (incomingVerifiedUtc != null) ps.setLong(12, incomingVerifiedUtc) else ps.setNull(12, java.sql.Types.BIGINT)
                            ps.executeUpdate()
                        }
                        added++
                    } else {
                        val mergedStatus = if (existing.status == "REVOKED" || incomingStatus == "REVOKED") "REVOKED" else "ACTIVE"
                        val statusChanged = mergedStatus != existing.status
                        val advanceCounter = incomingCounter != null &&
                            (existing.lastAcceptedCounter == null || incomingCounter > existing.lastAcceptedCounter)

                        if (statusChanged || advanceCounter) {
                            if (advanceCounter) {
                                conn.prepareStatement(
                                    "UPDATE keys SET status = ?, last_accepted_counter = ?, last_otp_digest = ?, last_verified_utc = ? WHERE key_id = ?"
                                ).use { ps ->
                                    ps.setString(1, mergedStatus)
                                    ps.setLong(2, incomingCounter!!)
                                    if (incomingDigest != null) ps.setString(3, incomingDigest) else ps.setNull(3, java.sql.Types.VARCHAR)
                                    if (incomingVerifiedUtc != null) ps.setLong(4, incomingVerifiedUtc) else ps.setNull(4, java.sql.Types.BIGINT)
                                    ps.setString(5, existing.keyId)
                                    ps.executeUpdate()
                                }
                            } else {
                                conn.prepareStatement("UPDATE keys SET status = ? WHERE key_id = ?").use { ps ->
                                    ps.setString(1, mergedStatus)
                                    ps.setString(2, existing.keyId)
                                    ps.executeUpdate()
                                }
                            }
                            updated++
                        } else {
                            unchanged++
                        }
                    }
                }
            }

            val incomingMaxSeen = (incoming["maxSeenUtcSec"] as? Number)?.toLong()
            val localMaxSeen = getMeta("max_seen_utc")?.toLongOrNull()
            if (incomingMaxSeen != null && (localMaxSeen == null || incomingMaxSeen > localMaxSeen)) {
                setMeta("max_seen_utc", incomingMaxSeen.toString())
            }

            writeAudit(
                nowUtcSec,
                null,
                null,
                "BACKUP_IMPORT",
                "OK",
                "added=$added, updated=$updated, unchanged=$unchanged"
            )
            conn.commit()
            return BackupImportSummary(added = added, updated = updated, unchanged = unchanged)
        } catch (t: Throwable) {
            try { conn.rollback() } catch (_: Exception) {}
            throw t
        } finally {
            conn.autoCommit = true
        }
    }

    fun randomAuditSample(count: Int): List<KeyRecordMeta> {
        val active = listKeys().filter { it.status == "ACTIVE" }.toMutableList()
        val rng = SecureRandom()
        val picked = mutableListOf<KeyRecordMeta>()
        while (active.isNotEmpty() && picked.size < count) {
            picked.add(active.removeAt(rng.nextInt(active.size)))
        }
        return picked
    }

    private data class EncryptedKeyRow(val meta: KeyRecordMeta, val encryptedBlob: ByteArray)

    private fun loadEncryptedRow(selector: String): EncryptedKeyRow? {
        val clean = selector.trim()
        val fpNorm = clean.uppercase()
        conn.prepareStatement(
            """
            SELECT key_id, version, issuer_tag_hex, fingerprint, label, holder, status, created_utc, last_accepted_counter, last_verified_utc, encrypted_key
            FROM keys
            WHERE key_id = ? OR UPPER(fingerprint) = ? OR label = ?
            LIMIT 1
            """.trimIndent()
        ).use { ps ->
            ps.setString(1, clean)
            ps.setString(2, fpNorm)
            ps.setString(3, clean)
            ps.executeQuery().use { rs ->
                return if (rs.next()) EncryptedKeyRow(readMeta(rs), rs.getBytes("encrypted_key")) else null
            }
        }
    }

    private fun readMeta(rs: java.sql.ResultSet): KeyRecordMeta {
        val lastC = rs.getObject("last_accepted_counter")?.let { (it as Number).toLong() }
        val lastV = rs.getObject("last_verified_utc")?.let { (it as Number).toLong() }
        return KeyRecordMeta(
            keyId = rs.getString("key_id"),
            version = rs.getInt("version"),
            issuerTagHex = rs.getString("issuer_tag_hex"),
            fingerprint = rs.getString("fingerprint"),
            label = rs.getString("label"),
            holder = rs.getString("holder"),
            status = rs.getString("status"),
            createdUtc = rs.getLong("created_utc"),
            lastAcceptedCounter = lastC,
            lastVerifiedUtc = lastV
        )
    }

    private fun writeAudit(utcSec: Long, keyId: String?, fp: String?, action: String, result: String, detail: String) {
        conn.prepareStatement(
            "INSERT INTO audit_log(event_utc, key_id, fingerprint, action, result, detail) VALUES(?, ?, ?, ?, ?, ?)"
        ).use { ps ->
            ps.setLong(1, utcSec)
            ps.setString(2, keyId)
            ps.setString(3, fp)
            ps.setString(4, action)
            ps.setString(5, result)
            ps.setString(6, detail)
            ps.executeUpdate()
        }
    }

    override fun close() {
        CryptoUtils.wipe(localPepper)
        CryptoUtils.wipe(masterPassphrase)
        conn.close()
    }
}
