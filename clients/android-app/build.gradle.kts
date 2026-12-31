import java.io.File
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val versionPropsFile = rootProject.file("version.properties")
val versionProps = Properties().apply {
    if (versionPropsFile.isFile) {
        versionPropsFile.inputStream().use { load(it) }
    }
}
val appVersionName = versionProps.getProperty("androidVersion")?.trim()?.takeIf { it.isNotEmpty() } ?: "1.3.0"
val appVersionCode = run {
    val parts = appVersionName.split('.').mapNotNull { it.toIntOrNull() }
    val major = parts.getOrElse(0) { 1 }
    val minor = parts.getOrElse(1) { 0 }
    val patch = parts.getOrElse(2) { 0 }
    major * 10_000 + minor * 100 + patch
}

val signingPropsFile = rootProject.file("android-signing.properties")
val signingProps = Properties().apply {
    if (signingPropsFile.isFile) {
        signingPropsFile.inputStream().use { load(it) }
    }
}

fun resolveSigningValue(envKey: String, propKey: String): String? =
    System.getenv(envKey)?.trim()?.takeIf { it.isNotEmpty() }
        ?: signingProps.getProperty(propKey)?.trim()?.takeIf { it.isNotEmpty() }

val releaseStorePath = resolveSigningValue("OFFOTP_ANDROID_KEYSTORE_PATH", "storeFile")
val releaseStorePass = resolveSigningValue("OFFOTP_ANDROID_KEYSTORE_PASS", "storePassword")
val releaseKeyAlias = resolveSigningValue("OFFOTP_ANDROID_KEY_ALIAS", "keyAlias")
val releaseKeyPass = resolveSigningValue("OFFOTP_ANDROID_KEY_PASS", "keyPassword")

val releaseStoreFileObj: File? = releaseStorePath?.let { raw ->
    val f = File(raw)
    if (f.isAbsolute) f else rootProject.file(raw)
}

val hasValidReleaseSigning = releaseStoreFileObj != null &&
    releaseStoreFileObj.isFile &&
    !releaseStorePass.isNullOrEmpty() &&
    !releaseKeyAlias.isNullOrEmpty() &&
    !releaseKeyPass.isNullOrEmpty()

android {
    namespace = "com.offotp.android"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.offotp.android"
        minSdk = 24
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName
    }

    signingConfigs {
        if (hasValidReleaseSigning) {
            create("release") {
                storeFile = releaseStoreFileObj
                storePassword = releaseStorePass
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPass
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".preview"
            versionNameSuffix = "-preview"
            ndk {
                // Debug 保留 x86_64 便于模拟器联调
                abiFilters += listOf("arm64-v8a", "x86_64")
            }
        }
        release {
            // Release 仅打包纯净 arm64-v8a 并启用 R8 代码与资源裁剪
            isMinifyEnabled = true
            isShrinkResources = true
            ndk {
                abiFilters += listOf("arm64-v8a")
            }
            if (hasValidReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        isCoreLibraryDesugaringEnabled = true
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/AL2.0",
                "META-INF/LGPL2.1"
            )
        }
    }
}

val verifyReleaseSigning = tasks.register("verifyReleaseSigning") {
    val signingReady = hasValidReleaseSigning
    val storePathSnapshot = releaseStorePath
    doLast {
        if (!signingReady) {
            val detail = if (storePathSnapshot != null) {
                "检测到签名密钥库路径 '$storePathSnapshot' 不存在或口令/别名不完整。"
            } else {
                "未配置 Release 签名密钥库（既未设置 OFFOTP_ANDROID_KEYSTORE_* 环境变量，也未找到 android-signing.properties）。"
            }
            throw GradleException(
                "拒绝构建未正式签名的 Android Release APK：$detail\n" +
                    "请先运行交互式配置脚本初始化正式签名：\n" +
                    "  powershell -ExecutionPolicy Bypass -File scripts/setup-android-signing.ps1"
            )
        }
    }
}

tasks.matching { it.name in setOf("assembleRelease", "bundleRelease", "packageRelease") }.configureEach {
    dependsOn(verifyReleaseSigning)
}

dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs_nio:2.1.5")
    implementation(project(":design-core"))
    implementation(project(":design-components"))
    implementation(project(":client-core"))
    implementation(libs.androidx.core.ktx)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.miuix.ui)
    implementation(libs.miuix.blur)
    implementation(libs.miuix.glass)
    implementation(libs.coroutines.android)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.icons.extended)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
}
