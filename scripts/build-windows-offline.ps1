<#
.SYNOPSIS
    KOTP (OFFOTP-V1) Windows x64 与 Android arm64-v8a 离线产物构建脚本
.DESCRIPTION
    支持基于根目录 version.properties 的双端版本联动规则：
    - 默认：重构全量产物（含桌面端），并将 desktopVersion 自动同步对齐 androidVersion。
    - -AndroidOnly：仅重打 Android Release APK，桌面端不重构且保留原 desktopVersion。
    - -Bump：在本次构建前先将 androidVersion 修订号 +0.0.1（若未指定 -AndroidOnly，桌面端同步对齐新版本）。
#>
param(
    [switch]$Bump,
    [switch]$AndroidOnly
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# 读取并按规则维护根目录 version.properties
$VersionFile = Join-Path $Root "version.properties"
$androidVer = "1.1.1"
$desktopVer = "1.1.1"
if (Test-Path $VersionFile) {
    foreach ($line in Get-Content $VersionFile -Encoding UTF8) {
        $t = $line.Trim()
        if ($t -match '^androidVersion\s*=\s*(.+)$') { $androidVer = $Matches[1].Trim() }
        if ($t -match '^desktopVersion\s*=\s*(.+)$') { $desktopVer = $Matches[1].Trim() }
    }
}

function Bump-PatchVersion([string]$ver) {
    $parts = $ver.Split('.')
    if ($parts.Length -ne 3) { throw "非法版本号格式（需为 major.minor.patch）: $ver" }
    $maj = [int]$parts[0]; $min = [int]$parts[1]; $pat = [int]$parts[2] + 1
    return "$maj.$min.$pat"
}

$versionDirty = $false
if ($Bump) {
    $androidVer = Bump-PatchVersion $androidVer
    $versionDirty = $true
}
if (-not $AndroidOnly -and $desktopVer -ne $androidVer) {
    # 桌面端参与本次重构时，自动同步对齐 APP 版本号
    $desktopVer = $androidVer
    $versionDirty = $true
}
if ($versionDirty -or -not (Test-Path $VersionFile)) {
    $content = @(
        "# KOTP 双端统一版本配置文件"
        "# 规则：每次正式重构修订号 +0.0.1；桌面端不重构时保留原版本，重构时自动同步对齐 androidVersion。"
        "androidVersion=$androidVer"
        "desktopVersion=$desktopVer"
    ) -join "`n"
    [IO.File]::WriteAllText($VersionFile, "$content`n", [Text.UTF8Encoding]::new($false))
}

Write-Host "==> 版本状态：Android v$androidVer | Desktop v$desktopVer$(if ($AndroidOnly) { '（本次仅构 Android，桌面端保留原版本）' } else { '（双端同步重构）' })"

$GradleBin = if (Test-Path "$Root\gradlew.bat") {
    "$Root\gradlew.bat"
} else {
    Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists" -Recurse -Filter "gradle.bat" | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $GradleBin) { throw "未找到 Gradle 可执行文件，请先安装或生成 gradlew.bat" }

# 前置检查 Android Release 签名配置，杜绝误打 Debug 包
$SigningProps = Join-Path $Root "android-signing.properties"
$HasEnvSigning = (-not [string]::IsNullOrWhiteSpace($env:OFFOTP_ANDROID_KEYSTORE_PATH)) -and
                 (-not [string]::IsNullOrWhiteSpace($env:OFFOTP_ANDROID_KEYSTORE_PASS)) -and
                 (-not [string]::IsNullOrWhiteSpace($env:OFFOTP_ANDROID_KEY_ALIAS)) -and
                 (-not [string]::IsNullOrWhiteSpace($env:OFFOTP_ANDROID_KEY_PASS))
if (-not $HasEnvSigning -and -not (Test-Path $SigningProps)) {
    throw @"
未检测到 Android Release 正式签名配置，拒绝回退构建 Debug 包！
请先运行中文交互式签名初始化脚本（或注入 OFFOTP_ANDROID_KEYSTORE_* 环境变量）：
  powershell -ExecutionPolicy Bypass -File scripts/setup-android-signing.ps1
"@
}

Write-Host "==> 1. 运行全量密码学向量、验证方防重放、客户端核心与桌面端测试..."
& $GradleBin :core:test :verifier-cli:test :client-core:test :desktop-app:test --console=plain
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$DistDir = Join-Path $Root "dist\offline-bundle"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

if (-not $AndroidOnly) {
    Write-Host "==> 2. 构建验证方离线 CLI (otp-verify) 独立 Fat JAR..."
    & $GradleBin :verifier-cli:fatJar --console=plain
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> 3. 构建 Windows x64 桌面端自包含离线应用镜像与 MSI 安装包 (v$desktopVer)..."
    & $GradleBin :desktop-app:createDistributable :desktop-app:packageMsi --console=plain
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # 拷贝验证方离线 CLI 与启动器
    $CliJar = Get-ChildItem "$Root\verifier\cli\build\libs\otp-verify*all.jar" | Select-Object -First 1
    Copy-Item $CliJar.FullName (Join-Path $DistDir "otp-verify.jar") -Force
    @"
@echo off
java -jar "%~dp0otp-verify.jar" %*
"@ | Set-Content -Encoding ASCII (Join-Path $DistDir "otp-verify.bat")

    # 打包 Windows 桌面自包含便携版 ZIP（自带裁剪 JRE，离线即开即用，无需联网激活）
    $WinAppImg = "$Root\clients\desktop-app\build\compose\binaries\main\app\OFFOTP-Authenticator"
    if (Test-Path $WinAppImg) {
        $WinZip = Join-Path $DistDir "OFFOTP-Authenticator-windows-x64-portable.zip"
        if (Test-Path $WinZip) { Remove-Item $WinZip -Force }
        Compress-Archive -Path "$WinAppImg\*" -DestinationPath $WinZip -CompressionLevel Optimal
    }

    # 拷贝 Windows MSI 离线安装器（匹配当前 desktopVersion）
    $Msi = Get-ChildItem "$Root\clients\desktop-app\build\compose\binaries\main\msi\*$desktopVer*.msi" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $Msi) {
        $Msi = Get-ChildItem "$Root\clients\desktop-app\build\compose\binaries\main\msi\*.msi" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    }
    if ($Msi) {
        Copy-Item $Msi.FullName (Join-Path $DistDir "OFFOTP-Authenticator-windows-x64.msi") -Force
    }
}

Write-Host "==> 4. 构建 Android 7+ 纯净 arm64-v8a 正式签名 Release APK (v$androidVer，含 R8 裁剪)..."
& $GradleBin :android-app:assembleRelease --console=plain
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 拷贝已正式签名的 Android arm64-v8a Release APK（严禁拷贝 unsigned 或 debug APK）
$Apk = Get-ChildItem "$Root\clients\android-app\build\outputs\apk\release\*.apk" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notlike "*-unsigned.apk" } |
    Select-Object -First 1
if (-not $Apk) {
    throw "未在 clients\android-app\build\outputs\apk\release 中找到已正式签名的 Release APK。"
}
Copy-Item $Apk.FullName (Join-Path $DistDir "OFFOTP-Authenticator-android-arm64-v8a.apk") -Force

# 生成 SHA256SUMS.txt
$SumFile = Join-Path $DistDir "SHA256SUMS.txt"
Get-ChildItem $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$h  $($_.Name)"
} | Set-Content -Encoding UTF8 $SumFile

Write-Host "`n离线产物已输出至: $DistDir (Android v$androidVer | Desktop v$desktopVer)"
Get-Content $SumFile
