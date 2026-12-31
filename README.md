# Verify · 二次离线验证器

Verify 可独立使用，也可作为不同项目的二次验证组件。它在本地生成动态口令，无需联网或注册账户，支持 Windows、Linux 和 Android。

## 项目接入

- 已使用 TOTP 或 HOTP 的项目可通过 `otpauth://` 二维码添加验证条目。
- 使用 KOTP 的项目可参考 [Kotlin 核心库](libs/core)、[命令行验证示例](verifier/cli)和[测试向量](docs/kotp-test-vectors.json)。Verify 每 30 秒生成一组六位验证码。

接入项目负责校验验证码，并决定何时要求验证、如何绑定设备及找回访问权限。

## 配对

1. 在需要验证的应用中开启二次验证。
2. 用 Verify 扫描二维码，或在添加页手动输入密钥。若应用支持同机添加，可直接打开本机 Verify。Windows 和 Linux 用户请先启动并解锁 Verify。
3. 核对条目信息，确认添加后回到原应用输入动态口令。若应用提供恢复码，请另行妥善保存。更换验证器时，先确认新条目可用，再删除旧条目。

使用 KOTP 或 TOTP 时，请确保两端系统时间准确。

## 数据与升级

Verify 1.2.0 支持离线批量迁移，已移除 Vaultwarden 和网络校时功能。旧密码库缓存保留在原位置，应用不再读取。

桌面端沿用 OFFOTP 的用户数据目录。升级前导出加密的 .kotp 备份，另存密码，并关闭旧进程。应用锁可在设置页启用。导入保留已有条目，重复 HOTP 保留较大的计数。口令库不可读时先保存原始文件和本地自动密钥，勿清空目录。Android 预览包使用 com.offotp.android.preview，和正式包分开安装，有独立数据。不要卸载旧版。正式升级需原 Android 应用签名。回退前把新增条目另存加密备份，在隔离副本验证旧版可读取后再恢复。

## 构建

推送到 `main` 或在 Actions 中手动运行 [Verify offline packages](.github/workflows/offline-release.yml) 可构建 Windows x64、Linux AMD64、Linux ARM64 和 Android 预览包。覆盖升级 Android 正式版需使用原签名。请将密钥库和签名配置保存在本地。

JDK 21。运行 `./gradlew :core:test :client-core:test :desktop-app:test :verifier-cli:test`。Windows 使用 gradlew.bat 和 `:desktop-app:createDistributable`，Linux 使用 `bash scripts/build-linux-offline.sh`。安卓使用 SDK 37.2 和 `:android-app:assembleDebug`，最低 API 24。正式构建 `:android-app:assembleRelease` 必须另外配置原签名。DesignKit 组件及主题见 design-components 和 design-core。
