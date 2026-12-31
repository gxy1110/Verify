import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import java.util.Properties

val versionPropsFile = rootProject.file("version.properties")
val versionProps = Properties().apply {
    if (versionPropsFile.isFile) {
        versionPropsFile.inputStream().use { load(it) }
    }
}
val desktopVersionName = versionProps.getProperty("desktopVersion")?.trim()?.takeIf { it.isNotEmpty() } ?: "1.1.1"

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.jetbrains.compose)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":client-core"))
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
    implementation(compose.materialIconsExtended)
    implementation(libs.coroutines.swing)
    implementation(libs.zxing.core)
    implementation(libs.zxing.javase)
    implementation(libs.jna)
    implementation(libs.jna.platform)

    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}

val generateAppVersionResource = tasks.register("generateAppVersionResource") {
    val outDir = layout.buildDirectory.dir("generated/version")
    val ver = desktopVersionName
    inputs.property("desktopVersion", ver)
    outputs.dir(outDir)
    doLast {
        val f = outDir.get().file("app-version.txt").asFile
        f.parentFile.mkdirs()
        f.writeText(ver, Charsets.UTF_8)
    }
}

sourceSets.named("main") {
    resources.srcDir(generateAppVersionResource)
}

compose.desktop {
    application {
        mainClass = "com.offotp.desktop.MainKt"
        nativeDistributions {
            targetFormats(TargetFormat.Exe, TargetFormat.Msi, TargetFormat.Deb, TargetFormat.AppImage)
            packageName = "OFFOTP-Authenticator"
            packageVersion = desktopVersionName
            // WiX light.exe 在 en-US/CI 环境下默认使用 codepage 1252，MSI 描述需保持纯 ASCII 避免 LGHT0311
            description = "KOTP (OFFOTP-V1) Offline-First Authenticator"
            vendor = "OFFOTP"
            modules("java.desktop", "java.logging", "java.naming", "jdk.crypto.ec")
            windows {
                iconFile.set(project.file("icons/app-icon.ico"))
                menuGroup = "OFFOTP"
                shortcut = true
                perUserInstall = true
            }
            linux {
                iconFile.set(project.file("icons/app-icon.png"))
                packageName = "offotp-authenticator"
                shortcut = true
            }
        }
    }
}
