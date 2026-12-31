# Keep BouncyCastle Argon2 & JCA providers intact
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-dontwarn javax.naming.**

# Keep ZXing QR decoding core
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**

# Keep CameraX initialization & reflection entry points
-keep class androidx.camera.** { *; }
-keep interface androidx.camera.** { *; }
-dontwarn androidx.camera.**

# Preserve OFFOTP error codes & core models
-keep enum com.offotp.core.OffOtpErrorCode { *; }
-keep enum com.offotp.core.ReplayAndClockGuard$ClockStatus { *; }
