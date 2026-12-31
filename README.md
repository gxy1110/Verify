# Verify · 离线二次验证器

Verify 是一款纯离线 Android 动态验证码应用，同时提供多语言轻量接入组件包（`sdk/`），方便快速为其他应用与网页添加二次验证能力。全程零网络权限，支持标准 TOTP / HOTP（`otpauth://`）与 Verify 离线动态口令协议 KOTP（`kotp://v1`）。

## 核心特性

- **纯离线运行**：Android 安装包已显式移除 `INTERNET` 权限，所有密钥加密存储于本地。
- **DesignKit 双风格界面**：完整基于 `design-core` 与 `design-components` 构建，支持 Miuix 与 Material 3 Expressive、跟随系统/浅色/深色模式、折叠大标题、横滑翻页、液态玻璃悬浮底栏及宽屏侧栏。
- **极简安全体验**：防截屏保护、应用锁、加密 `.kotp` 备份与合并恢复、显式复制自动清空剪贴板、扫码/粘贴/手动添加（高级参数折叠收纳）。
- **开放对接能力**：注册 `kotp://v1`、`offotp://v1`、`otpauth://`、`otpauth-migration://` 通用深链（必经核对确认页防静默注入），并向下兼容已有本机 `PAIR` 通道。

## 快速接入其他项目与网页

详见 [sdk/README.md](sdk/README.md)：

- **网页组件**：直接引入 [sdk/js/verify-widget.mjs](sdk/js/verify-widget.mjs)，使用 `<verify-widget>` 即可渲染离线配对二维码、一键唤起 Verify 按钮与 6 位码输入框（支持对接自有后端或本地离线校验），参考 [sdk/js/demo.html](sdk/js/demo.html)。
- **多语言零依赖验证核心**：
  - JS / TypeScript（浏览器 & Node 18+）：[sdk/js/kotp-core.mjs](sdk/js/kotp-core.mjs)
  - Python 3.9+：[sdk/python/kotp_verifier.py](sdk/python/kotp_verifier.py)
  - Go 1.21+：[sdk/go/kotp_verifier.go](sdk/go/kotp_verifier.go)
  - JVM（Kotlin / Java）：复用 [libs/core](libs/core)，参考 [sdk/jvm/README.md](sdk/jvm/README.md)
- **官方固化测试向量**：[docs/kotp-test-vectors.json](docs/kotp-test-vectors.json)（13 正例 + 4 负例 + 窗口边界）。

## 数据与升级兼容

- 保留原有 Android 包名（正式包 `com.offotp.android`，预览包 `com.offotp.android.preview`）及本地存储目录，兼容历史版本加密口令库与 `.kotp` 加密备份。
- 正式版覆盖升级需使用原签名配置（可通过 [scripts/setup-android-signing.ps1](scripts/setup-android-signing.ps1) 在本地初始化，签名文件已被 `.gitignore` 忽略）。

## 构建（GitHub Actions）

推送到 `main` 或在 Actions 中手动触发 [Verify Android & SDK CI](.github/workflows/offline-release.yml)，将自动完成：
1. JS / Python / Go SDK 跨语言测试向量验证；
2. `:core:test`、`:client-core:test`、`:android-app:testDebugUnitTest` 单元测试；
3. Android 预览版 APK 构建与无网络权限校验。
