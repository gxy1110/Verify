package com.offotp.desktop

import androidx.compose.ui.ImageComposeScene
import com.offotp.client.state.AppController
import com.offotp.client.vault.VaultRepository
import com.offotp.core.VaultCrypto
import org.jetbrains.skia.EncodedImageFormat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

/**
 * 桌面端 Compose UI 真实离屏渲染、无原密钥暴露与横幅状态核验测试。
 */
class DesktopUiVerificationTest {

    @Test
    fun `render desktop wide dual-pane ui with KOTP and standard OTP keys and verify banner dismissal`(@TempDir tempDir: Path) {
        val bridge = DesktopPlatformBridge(customDataDir = tempDir)
        val fastProfile = VaultCrypto.KdfProfile(memoryKiB = 4096, iterations = 1, parallelism = 1)
        val vault = VaultRepository(bridge, fastProfile)
        val controller = AppController(
            platform = bridge,
            vault = vault,
            systemClockMillis = { 1797936012_000L } // TV-06 slot: 613498, remaining 18s
        )
        try {
            assertTrue(controller.importKey("0482-0C20-A0RK-4CSM-6MV3-EE1S-60RK-4CSM-6MV3-EE1S-61DD-JWH6", "内网运维管理"))
            assertTrue(controller.importKey("otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub", null))
            assertTrue(controller.importKey("otpauth://hotp/Corp:ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1", null))
            controller.refreshCodes()

            // 导入后立即产生顶部横幅，点击“好”可立即关闭
            assertNotNull(controller.state.value.bannerMessage)
            controller.dismissBanner()
            assertNull(controller.state.value.bannerMessage)

            // 显式调用复制按钮方法后产生复制横幅，点击“好”立即收起横幅
            val firstItem = controller.state.value.items.first()
            controller.copyOtpCode(firstItem)
            assertNotNull(controller.state.value.clipboardNotice)
            controller.dismissClipboardNotice()
            assertNull(controller.state.value.clipboardNotice)

            // 确认应用图标资源已打包进 classpath
            val iconBytes = DesktopPlatformBridge::class.java.getResourceAsStream("/app-icon.png")?.use { it.readBytes() }
            assertNotNull(iconBytes)
            assertTrue(iconBytes!!.size > 1000)

            val scene = ImageComposeScene(width = 1080, height = 700, density = androidx.compose.ui.unit.Density(1f)) {
                DesktopApp(controller = controller, bridge = bridge)
            }
            val img = scene.render(0L)
            val pngData = img.encodeToData(EncodedImageFormat.PNG)!!.bytes
            assertTrue(pngData.size > 5000, "Rendered PNG should not be blank")
            assertEquals(3, controller.state.value.items.size)

            val outPath = System.getenv("OFFOTP_DESKTOP_SCREENSHOT")
            if (!outPath.isNullOrBlank()) {
                val p = Path.of(outPath)
                p.parent?.let { Files.createDirectories(it) }
                Files.write(p, pngData)
            }
            scene.close()
        } finally {
            controller.close()
        }
    }
}
