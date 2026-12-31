# JVM（Kotlin / Java）接入指南

在 Kotlin / Java 服务端或客户端项目中，可直接复用本仓库零网络依赖的 `libs/core` 模块。

```kotlin
import com.offotp.core.KeyPayload
import com.offotp.core.OffOtpEngine
import com.offotp.core.ReplayAndClockGuard
import java.time.Instant

// 1. 生成绑定密钥与配对链接（用于展示二维码或唤起 Verify）
val (encodedKey, pairingUri, checkCode) = KeyPayload.generateV1().use { key ->
    Triple(key.toEncodedString(), key.toOfflineQrUri("MyService"), key.fingerprint)
}

// 2. 服务端校验用户输入的 6 位动态码
fun verifyCode(
    encodedKey: String,
    candidateOtp: String,
    maxSeenUtcSec: Long?,
    lastAcceptedCounter: Long?,
    nowUtcSec: Long = Instant.now().epochSecond
): Pair<Boolean, String> {
    val clock = ReplayAndClockGuard.assessVerifierClock(nowUtcSec, maxSeenUtcSec)
    if (clock.blocking) return false to clock.message

    KeyPayload.parse(encodedKey).use { key ->
        val win = OffOtpEngine.verifyWindow(key, candidateOtp, nowUtcSec)
        if (!win.matched || win.matchedCounter == null) {
            return false to "验证码错误或已过期"
        }
        if (ReplayAndClockGuard.isReplay(lastAcceptedCounter, win.matchedCounter!!)) {
            return false to "验证码已被使用"
        }
        return true to "OK"
    }
}
```
