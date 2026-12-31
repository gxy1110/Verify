<#
.SYNOPSIS
    OFFOTP Android Release 正式签名交互式初始化与校验脚本
.DESCRIPTION
    逐项以中文提示当前签名配置状态，支持自动通过 JDK keytool 生成 4096-bit RSA PKCS12 正式签名密钥库或绑定已有密钥库，
    写入已加入 .gitignore 的 android-signing.properties，收紧当前用户独占 ACL 权限，并在保存后自动执行 keytool 校验。
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$PropsFile = Join-Path $Root "android-signing.properties"
$DefaultKeystore = Join-Path $env:USERPROFILE ".offotp-keys\offotp-release.p12"
$DefaultAlias = "offotp-release"

function Clean-Input([string]$Raw) {
    if ($null -eq $Raw) { return "" }
    $s = $Raw.Trim()
    if (($s.StartsWith('"') -and $s.EndsWith('"')) -or ($s.StartsWith("'") -and $s.EndsWith("'"))) {
        if ($s.Length -ge 2) { $s = $s.Substring(1, $s.Length - 2).Trim() }
    }
    return $s
}

function Read-ExistingProps([string]$Path) {
    $map = @{}
    if (-not (Test-Path $Path)) { return $map }
    foreach ($line in Get-Content $Path -Encoding UTF8) {
        $t = $line.Trim()
        if ([string]::IsNullOrEmpty($t) -or $t.StartsWith("#")) { continue }
        $idx = $t.IndexOf("=")
        if ($idx -gt 0) {
            $k = $t.Substring(0, $idx).Trim()
            $v = $t.Substring($idx + 1).Trim().Replace('\\', '\').Replace('\:', ':')
            $map[$k] = $v
        }
    }
    return $map
}

function Escape-PropValue([string]$Val) {
    return $Val.Replace('\', '\\')
}

function Read-MaskedPassword([string]$Prompt, [string]$Existing) {
    $hint = if ($Existing) { "（已配置：******，直接回车保留原值）" } else { "（至少 6 位，输入时隐藏）" }
    while ($true) {
        $sec = Read-Host -Prompt "$Prompt $hint" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try {
            $plain = Clean-Input ([Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr))
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        if ([string]::IsNullOrEmpty($plain) -and $Existing) {
            return $Existing
        }
        if ($plain.Length -lt 6) {
            Write-Host "  [提示] 口令至少需要 6 位字符，请重新输入。" -ForegroundColor Yellow
            continue
        }
        return $plain
    }
}

function Restrict-UserOnlyAcl([string]$TargetPath) {
    try {
        $user = "$env:USERDOMAIN\$env:USERNAME"
        & icacls $TargetPath /inheritance:r /grant:r "${user}:(R,W)" | Out-Null
    } catch {
        Write-Host "  [警告] 收紧文件权限失败（请手动检查 NTFS ACL）：$TargetPath" -ForegroundColor Yellow
    }
}

function Resolve-Keytool {
    $cmd = Get-Command keytool -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($env:JAVA_HOME) {
        $candidate = Join-Path $env:JAVA_HOME "bin\keytool.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    $jdk = Get-ChildItem "C:\Program Files" -Recurse -Filter "keytool.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($jdk) { return $jdk.FullName }
    throw "未找到 JDK keytool，请确认已安装 JDK 17/21 并配置 JAVA_HOME 或 PATH。"
}

$Keytool = Resolve-Keytool
$Existing = Read-ExistingProps $PropsFile

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  OFFOTP Android Release 正式签名交互式配置向导" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
if ($Existing.Count -gt 0) {
    Write-Host "当前配置状态（来自 android-signing.properties）："
    Write-Host "  密钥库路径 : $($Existing['storeFile'])"
    Write-Host "  密钥别名   : $($Existing['keyAlias'])"
    Write-Host "  密钥库口令 : $(if ($Existing['storePassword']) { '已配置 (******)' } else { '未配置' })"
    Write-Host "  密钥口令   : $(if ($Existing['keyPassword']) { '已配置 (******)' } else { '未配置' })"
} else {
    Write-Host "当前尚未配置 android-signing.properties，将引导创建或绑定正式签名密钥库。"
}
Write-Host ""

# 1. 密钥库路径
$curPath = if ($Existing['storeFile']) { $Existing['storeFile'] } else { $DefaultKeystore }
$inputPath = Clean-Input (Read-Host "1/4 请输入签名密钥库路径 [回车默认: $curPath]")
$StorePath = if ([string]::IsNullOrEmpty($inputPath)) { $curPath } else { $inputPath }

# 2. 密钥别名
$curAlias = if ($Existing['keyAlias']) { $Existing['keyAlias'] } else { $DefaultAlias }
$inputAlias = Clean-Input (Read-Host "2/4 请输入密钥别名 (Alias) [回车默认: $curAlias]")
$KeyAlias = if ([string]::IsNullOrEmpty($inputAlias)) { $curAlias } else { $inputAlias }

# 3. 密钥库口令与密钥口令
$StorePass = Read-MaskedPassword "3/4 请输入密钥库口令 (storePassword)" $Existing['storePassword']
$KeyPass = Read-MaskedPassword "4/4 请输入签名密钥口令 (keyPassword，建议与密钥库口令一致)" $(if ($Existing['keyPassword']) { $Existing['keyPassword'] } else { $StorePass })

# 若密钥库不存在，交互确认后自动离线生成 4096-bit RSA PKCS12 证书
$StoreDir = Split-Path -Parent $StorePath
if ($StoreDir -and -not (Test-Path $StoreDir)) {
    New-Item -ItemType Directory -Force -Path $StoreDir | Out-Null
}

if (-not (Test-Path $StorePath)) {
    Write-Host ""
    $createAns = Clean-Input (Read-Host "密钥库文件尚不存在，是否立即离线生成新的 4096-bit RSA PKCS12 正式签名密钥库？[Y/n]")
    if ($createAns -and $createAns.ToLower() -notin @("y", "yes")) {
        throw "已取消操作：指定的密钥库文件不存在 ($StorePath)"
    }
    $orgInput = Clean-Input (Read-Host "证书组织/签发名称 (CN) [回车默认: OFFOTP Release]")
    $cn = if ([string]::IsNullOrEmpty($orgInput)) { "OFFOTP Release" } else { $orgInput }

    Write-Host "==> 正在使用 keytool 离线生成 4096-bit RSA 密钥库（有效期 25 年）..." -ForegroundColor Cyan
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Keytool -genkeypair `
            -storetype PKCS12 `
            -keystore $StorePath `
            -alias $KeyAlias `
            -keyalg RSA `
            -keysize 4096 `
            -validity 9125 `
            -storepass $StorePass `
            -keypass $KeyPass `
            -dname "CN=$cn, O=OFFOTP, C=CN" 2>&1 | Out-Null
        $ktExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($ktExit -ne 0) {
        throw "keytool 生成签名密钥库失败（退出码 $ktExit）"
    }
    Restrict-UserOnlyAcl $StorePath
    Write-Host "  [成功] 已生成密钥库并收紧当前用户独占访问权限：$StorePath" -ForegroundColor Green
}

# 写入 android-signing.properties（UTF-8 无 BOM）
$lines = @(
    "# OFFOTP Android Release signing configuration (local only, gitignored)",
    "storeFile=$(Escape-PropValue $StorePath)",
    "storePassword=$(Escape-PropValue $StorePass)",
    "keyAlias=$(Escape-PropValue $KeyAlias)",
    "keyPassword=$(Escape-PropValue $KeyPass)"
)
[System.IO.File]::WriteAllLines($PropsFile, $lines, (New-Object System.Text.UTF8Encoding($false)))
Restrict-UserOnlyAcl $PropsFile
Write-Host "==> 已写入本地签名配置文件并收紧权限：$PropsFile" -ForegroundColor Green

# 保存后自动执行 keytool 校验
Write-Host "==> 正在校验密钥库路径、别名与口令..." -ForegroundColor Cyan
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $verifyOut = & $Keytool -list -v -keystore $StorePath -alias $KeyAlias -storepass $StorePass 2>&1
    $verifyExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
}
if ($verifyExit -ne 0) {
    Write-Host $verifyOut -ForegroundColor Red
    throw "签名配置校验失败：请检查密钥库路径、别名或口令是否正确。"
}

$sha256Line = ($verifyOut | Select-String -Pattern "SHA256:" | Select-Object -First 1)
Write-Host ""
Write-Host "✓ 签名配置校验通过！" -ForegroundColor Green
if ($sha256Line) {
    Write-Host "  证书公钥指纹：$($sha256Line.ToString().Trim())" -ForegroundColor Gray
}
Write-Host "  重要提醒：请将密钥库 ($StorePath) 做好离线备份；后续若更换证书，Android 手机将无法直接覆盖升级。" -ForegroundColor Yellow
Write-Host "  下一步可直接运行：powershell -ExecutionPolicy Bypass -File scripts/build-windows-offline.ps1" -ForegroundColor Cyan
