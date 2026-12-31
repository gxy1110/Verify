package com.offotp.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import dev.daji.designkit.core.theme.DkTheme
import dev.daji.designkit.ui.DkButton
import dev.daji.designkit.ui.DkCard
import dev.daji.designkit.ui.DkEmptyState
import dev.daji.designkit.ui.DkIconButton
import dev.daji.designkit.ui.DkIcons
import dev.daji.designkit.ui.DkSpacing
import dev.daji.designkit.ui.DkText
import dev.daji.designkit.ui.DkTextStyle
import dev.daji.designkit.ui.dkColors
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 纯离线本地二维码扫描页（CameraX + ZXing 本地解码，零网络依赖）。
 * 强制开启防截屏，采用与主界面一致的 DesignKit 主题。
 */
class OfflineQrScannerActivity : ComponentActivity() {

    companion object {
        const val EXTRA_QR_TEXT = "extra_qr_text"
    }

    private val cameraExecutor = Executors.newSingleThreadExecutor()
    private val handled = AtomicBoolean(false)
    private var hasPermission by mutableStateOf(false)

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasPermission = granted
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        hasPermission = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (!hasPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }

        val appearance = AppearancePreferences.load(this)
        setContent {
            DkTheme(uiMode = appearance.uiMode, config = appearance.toThemeConfig()) {
                ScannerScreen(
                    hasPermission = hasPermission,
                    onRequestPermission = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                    onBack = { finish() },
                    onBindCamera = { previewView -> bindCamera(previewView) },
                )
            }
        }
    }

    private fun bindCamera(previewView: PreviewView) {
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener({
            try {
                val provider = providerFuture.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val reader = MultiFormatReader().apply {
                    setHints(mapOf(DecodeHintType.CHARACTER_SET to "UTF-8"))
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also {
                        it.setAnalyzer(cameraExecutor) { image ->
                            decodeFrameOffline(reader, image)
                        }
                    }
                provider.unbindAll()
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (_: Exception) {
                Toast.makeText(this, "相机暂时不可用，请改用粘贴或手动输入", Toast.LENGTH_LONG).show()
                finish()
            }
        }, ContextCompat.getMainExecutor(this))
    }

    private fun decodeFrameOffline(reader: MultiFormatReader, image: ImageProxy) {
        try {
            if (handled.get()) return
            val yPlane = image.planes[0]
            val buf = yPlane.buffer
            val data = ByteArray(buf.remaining())
            buf.get(data)
            val source = PlanarYUVLuminanceSource(
                data,
                yPlane.rowStride,
                image.height,
                0,
                0,
                image.width,
                image.height,
                false,
            )
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            val result = reader.decodeWithState(bitmap)
            if (result != null && handled.compareAndSet(false, true)) {
                runOnUiThread {
                    setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, result.text))
                    finish()
                }
            }
        } catch (_: Exception) {
            // 当前帧未检测到二维码，静默继续
        } finally {
            reader.reset()
            image.close()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        cameraExecutor.shutdown()
    }
}

@Composable
private fun ScannerScreen(
    hasPermission: Boolean,
    onRequestPermission: () -> Unit,
    onBack: () -> Unit,
    onBindCamera: (PreviewView) -> Unit,
) {
    val colors = dkColors()
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(if (hasPermission) Color.Black else colors.background),
    ) {
        if (hasPermission) {
            AndroidView(
                factory = { ctx -> PreviewView(ctx).also { onBindCamera(it) } },
                modifier = Modifier.fillMaxSize(),
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color.Black.copy(alpha = 0.42f))
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
                    .height(56.dp)
                    .padding(horizontal = DkSpacing.sm),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(DkSpacing.xs),
            ) {
                DkIconButton(DkIcons.back, "返回", onBack, tint = Color.White)
                DkText("扫描二维码", style = DkTextStyle.Title, color = Color.White)
            }
            DkCard(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
                    .padding(DkSpacing.lg),
                containerColor = colors.surfaceContainerHigh.copy(alpha = 0.94f),
            ) {
                DkText(
                    text = "将配对二维码对准取景框，识别全程在本地离线完成。",
                    style = DkTextStyle.Body,
                    color = colors.onSurface,
                )
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(56.dp)
                        .padding(horizontal = DkSpacing.sm),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    DkIconButton(DkIcons.back, "返回", onBack, tint = colors.onBackground)
                    DkText("扫描二维码", style = DkTextStyle.Title)
                }
                Box(
                    modifier = Modifier.weight(1f).fillMaxWidth().padding(horizontal = DkSpacing.xxl),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(DkSpacing.lg),
                    ) {
                        DkEmptyState(
                            title = "需要相机权限",
                            description = "仅用于本地离线识别配对二维码，画面不会离开设备。",
                            icon = Icons.Default.QrCodeScanner,
                        )
                        DkButton("授予相机权限", onRequestPermission)
                    }
                }
            }
        }
    }
}
