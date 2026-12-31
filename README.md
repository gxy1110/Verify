# Verify 1.2.0 离线验证器

本仓库的 `main` 分支维护验证器源码。配套工作台见 [gxy1110/gridlens](https://github.com/gxy1110/gridlens)。

Verify 为 GridLens 生成 30 秒更新的六位 KOTP，也支持常规 TOTP、HOTP、otpauth 和离线批量迁移。客户端已移除 Vaultwarden 和网络校时功能。旧密码库缓存保留在原位置，应用不再读取。设备时间需要准确。

## 配对

在 GridLens 选择开始配对。跨设备可用 Verify 扫码，或在添加页输入手工密钥。Windows 和 Linux 同机时，先启动 Verify 并解锁，随后在 GridLens 选择用本机 Verify 添加。Android 会定向打开应用。核对两端显示的设备和短编号，确认添加，回到 GridLens 手工输入验证码并另行保存恢复码。确认前取消不会切换旧绑定。换绑完成后可以按短编号删除旧条目。

## 数据与升级

桌面端沿用 OFFOTP 的用户数据目录。升级前导出加密的 .kotp 备份，另存密码，并关闭旧进程。应用锁可在设置页启用。导入保留已有条目，重复 HOTP 保留较大的计数。口令库不可读时先保存原始文件和本地自动密钥，勿清空目录。Android 预览包使用 com.offotp.android.preview，和正式包分开安装，有独立数据。不要卸载旧版。正式升级需原 Android 应用签名。回退前把新增条目另存加密备份，在隔离副本验证旧版可读取后再恢复。

## 构建

推送到 `main` 或在 Actions 中手动运行 [Verify offline packages](.github/workflows/offline-release.yml) 可构建 Windows x64、Linux AMD64、Linux ARM64 和 Android 预览包。覆盖升级 Android 正式版需使用原签名。请将密钥库和签名配置保存在本地。

JDK 21。运行 `./gradlew :core:test :client-core:test :desktop-app:test :verifier-cli:test`。Windows 使用 gradlew.bat 和 `:desktop-app:createDistributable`，Linux 使用 `bash scripts/build-linux-offline.sh`。安卓使用 SDK 37.2 和 `:android-app:assembleDebug`，最低 API 24。正式构建 `:android-app:assembleRelease` 必须另外配置原签名。DesignKit 组件及主题见 design-components 和 design-core。

Verify 与 GridLens 均无需在线账户。持有两款软件的人可在新设备自行建立新绑定。请保护两个应用的数据目录、加密备份及离线恢复码。
