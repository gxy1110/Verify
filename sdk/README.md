# Verify 接入组件包（SDK）

`sdk/` 为其他应用与网页提供零依赖、开箱即用的 Verify 二次验证接入能力，支持 **标准 TOTP (`otpauth://`)** 与 **Verify 离线协议 KOTP (`kotp://v1`)**。

## 目录结构

| 路径 | 适用场景 |
| :--- | :--- |
| `sdk/js/kotp-core.mjs` + `.d.ts` | 浏览器 / Node.js 18+ / Deno / Bun / Electron 通用验证核心（标准 WebCrypto） |
| `sdk/js/verify-widget.mjs` | 纯前端 Web Component（`<verify-widget>`）：内置离线配对二维码、一键唤起 Verify 按钮与 6 位码输入框 |
| `sdk/js/qr-svg.mjs` | 纯离线 QR SVG 生成器（零外部 CDN） |
| `sdk/js/demo.html` | 网页组件开箱示例 |
| `sdk/python/kotp_verifier.py` | Python 3.9+ 零依赖验证核心与防重放门禁 |
| `sdk/go/kotp_verifier.go` | Go 1.21+ 零依赖验证核心 |
| `sdk/jvm/README.md` | Kotlin / Java 直接复用 `libs/core` 指南 |

## 1. 网页快速添加 Verify 验证组件

### 公网网站（推荐：前端展示组件 + 后端校验）

1. 后端使用 `sdk/js/kotp-core.mjs`、`sdk/python/kotp_verifier.py`、`sdk/go/kotp_verifier.go` 或 `libs/core` 生成密钥，加密保存密钥，并向前端下发 `pairingUri`（`kotp://v1?...` 或 `otpauth://...`）与 `checkCode`（核对码）。
2. 前端引入 `<verify-widget>` 并将用户提交的 6 位码发往后端校验：

```html
<script type="module" src="./sdk/js/verify-widget.mjs"></script>
<verify-widget
  id="verifyBox"
  title="绑定 Verify 验证"
  pairing-uri="kotp://v1?k=...&label=MyWebApp"
  check-code="XAEH-T2WW"
></verify-widget>

<script type="module">
  const box = document.getElementById('verifyBox');
  box.verifier = async (code) => {
    const res = await fetch('/api/verify-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    });
    return await res.json(); // { ok: boolean, message?: string }
  };
</script>
```

> **安全提示**：公网 Web 应用请务必在**后端**保存密钥并执行校验，切勿将用户密钥明文暴露到不可信浏览器端。`local-key` / `initLocalPairing()` 仅适合本地离线工具或演示页面。

### 手机端网页 / 其他 Android 应用一键唤起 Verify

Verify Android 客户端已注册通用深链：
- `kotp://v1?k=<48位密钥>&label=<服务名>`
- `offotp://v1?k=<48位密钥>&label=<服务名>`
- `otpauth://totp/<服务名>:<账号>?secret=<Base32>&issuer=<服务名>`

在移动网页放置 `<a href="kotp://v1?...">在 Verify 中打开</a>` 或在 Android 应用发起 `Intent(Intent.ACTION_VIEW, Uri.parse(...))`，系统会直接拉起 Verify 进入「确认添加」页面，用户核对名称与核对码后一键完成绑定。

## 2. 安全接入基线

1. **绑定时必做回环校验**：向用户展示二维码后，要求用户输入 1 次当前 6 位验证码校验通过后再正式启用，防止设备时间偏差导致锁死。
2. **严格防重放**：记录每个密钥最后通过的时间片 `lastAcceptedCounter`，仅允许 `matchedCounter > lastAcceptedCounter`。
3. **时钟异常阻断**：检测到验证端时间回拨超过 2 秒或早于协议下界时应拒绝放行并告警。
4. **日志脱敏**：日志与异常中仅可记录 `keyId` 或核对码 `fingerprint`，严禁输出密钥或 6 位验证码。
5. **与静态加密隔离**：6 位动态码仅用于身份校验与会话放行，不得直接作为静态文件加密密钥。

## 3. 运行跨语言一致性自检

```bash
node sdk/js/test-vectors.mjs docs/kotp-test-vectors.json
python3 sdk/python/kotp_verifier.py --self-test docs/kotp-test-vectors.json
cd sdk/go && go test -v ./...
```
