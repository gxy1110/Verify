/**
 * 开箱即用的纯前端 Verify 验证 Web Component (<verify-widget>)。
 *
 * 零外部依赖、零网络外联，可在任意网页、Electron、Tauri、Vue、React 中直接使用：
 *   <script type="module" src="./verify-widget.mjs"></script>
 *   <verify-widget title="二次验证" pairing-uri="kotp://v1?k=...&label=MyApp" check-code="XAEH-T2WW"></verify-widget>
 *
 * 两种校验模式：
 *   1. 后端校验模式（推荐公网网站）：设置 `widget.verifier = async (code) => ({ ok, message })`
 *      或监听 `verify-submit` 事件（detail: { code }），将 6 位码发往后端验证。
 *   2. 本地离线门禁模式（内网/离线工具）：设置 `local-key` 属性或调用 `await widget.initLocalPairing({ label })`，
 *      组件直接在本地通过 WebCrypto 与单调防重放门禁验证。
 */

import { generateV1Key, parseKey, VerifyGate } from './kotp-core.mjs';
import { renderQrSvg } from './qr-svg.mjs';

const STYLES = `
:host {
  --vw-bg: #ffffff;
  --vw-surface: #f5f7fb;
  --vw-border: rgba(15, 23, 42, 0.12);
  --vw-text: #0f172a;
  --vw-muted: #475569;
  --vw-accent: #2563eb;
  --vw-accent-text: #ffffff;
  --vw-ok: #15803d;
  --vw-err: #dc2626;
  display: block;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  color: var(--vw-text);
}
@media (prefers-color-scheme: dark) {
  :host(:not([theme="light"])) {
    --vw-bg: #111827;
    --vw-surface: #1e293b;
    --vw-border: rgba(148, 163, 184, 0.22);
    --vw-text: #f8fafc;
    --vw-muted: #94a3b8;
    --vw-accent: #60a5fa;
    --vw-accent-text: #0f172a;
    --vw-ok: #4ade80;
    --vw-err: #f87171;
  }
}
:host([theme="dark"]) {
  --vw-bg: #111827;
  --vw-surface: #1e293b;
  --vw-border: rgba(148, 163, 184, 0.22);
  --vw-text: #f8fafc;
  --vw-muted: #94a3b8;
  --vw-accent: #60a5fa;
  --vw-accent-text: #0f172a;
  --vw-ok: #4ade80;
  --vw-err: #f87171;
}
.card {
  background: var(--vw-bg);
  border: 1px solid var(--vw-border);
  border-radius: 20px;
  padding: 20px;
  max-width: 380px;
  box-sizing: border-box;
}
.title {
  margin: 0 0 4px;
  font-size: 18px;
  font-weight: 600;
}
.desc {
  margin: 0 0 16px;
  font-size: 13px;
  line-height: 1.5;
  color: var(--vw-muted);
}
.pair-box {
  background: var(--vw-surface);
  border-radius: 16px;
  padding: 16px;
  margin-bottom: 16px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}
.qr {
  background: #ffffff;
  border-radius: 12px;
  padding: 8px;
  line-height: 0;
}
.qr svg {
  width: 172px;
  height: 172px;
  display: block;
}
.check-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px;
  color: var(--vw-muted);
}
.check-code strong {
  color: var(--vw-text);
  letter-spacing: 1px;
}
.deep-link {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  text-decoration: none;
  font-size: 13px;
  font-weight: 500;
  color: var(--vw-accent);
  padding: 6px 12px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--vw-accent) 12%, transparent);
}
.form {
  display: flex;
  gap: 8px;
}
input {
  flex: 1;
  min-width: 0;
  height: 44px;
  border-radius: 12px;
  border: 1px solid var(--vw-border);
  background: var(--vw-surface);
  color: var(--vw-text);
  padding: 0 14px;
  font-size: 20px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: 4px;
  text-align: center;
  outline: none;
}
input:focus {
  border-color: var(--vw-accent);
}
button {
  height: 44px;
  padding: 0 18px;
  border: none;
  border-radius: 12px;
  background: var(--vw-accent);
  color: var(--vw-accent-text);
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
}
button:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.status {
  margin-top: 10px;
  font-size: 13px;
  min-height: 18px;
}
.status.ok { color: var(--vw-ok); }
.status.err { color: var(--vw-err); }
`;

export class VerifyWidgetElement extends HTMLElement {
  static observedAttributes = ['title', 'description', 'pairing-uri', 'check-code', 'local-key', 'button-label'];

  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
    this._verifier = null;
    this._localKeyObj = null;
    this._gate = new VerifyGate();
    this._busy = false;
    this._statusText = '';
    this._statusKind = '';
  }

  /** 自定义异步校验回调：(code: string) => Promise<{ ok: boolean, message?: string }> */
  set verifier(fn) {
    this._verifier = typeof fn === 'function' ? fn : null;
  }

  get verifier() {
    return this._verifier;
  }

  connectedCallback() {
    this._syncLocalKey();
    this._render();
  }

  attributeChangedCallback(name) {
    if (name === 'local-key') {
      this._syncLocalKey();
    }
    this._render();
  }

  /** 离线场景快捷方法：在本地生成一组新密钥并展示配对二维码，返回 key 对象供宿主加密保存 */
  async initLocalPairing({ label = 'Verify Web' } = {}) {
    const key = await generateV1Key();
    this._localKeyObj = key;
    this.setAttribute('pairing-uri', key.toPairingUri(label));
    this.setAttribute('check-code', key.fingerprint);
    this._setStatus('请用 Verify 扫码或一键添加，然后输入 6 位验证码确认绑定', '');
    return key;
  }

  async _syncLocalKey() {
    const raw = this.getAttribute('local-key');
    if (!raw) {
      this._localKeyObj = null;
      return;
    }
    try {
      this._localKeyObj = await parseKey(raw);
      if (!this.getAttribute('check-code')) {
        this.setAttribute('check-code', this._localKeyObj.fingerprint);
      }
    } catch {
      this._localKeyObj = null;
      this._setStatus('本地密钥格式无效', 'err');
    }
  }

  _setStatus(text, kind) {
    this._statusText = text;
    this._statusKind = kind;
    const el = this.shadowRoot?.querySelector('.status');
    if (el) {
      el.textContent = text;
      el.className = `status ${kind}`.trim();
    }
  }

  async _handleSubmit(code) {
    const clean = String(code || '').replace(/\D+/g, '').slice(0, 6);
    if (clean.length !== 6) {
      this._setStatus('请输入完整的 6 位数字验证码', 'err');
      return;
    }
    this._busy = true;
    this._updateBusy();

    try {
      this.dispatchEvent(new CustomEvent('verify-submit', { detail: { code: clean }, bubbles: true, composed: true }));

      let result = null;
      if (this._verifier) {
        result = await this._verifier(clean);
      } else if (this._localKeyObj) {
        result = await this._gate.verifyAndConsume(this._localKeyObj, clean);
      } else {
        this._setStatus('已提交验证码，等待业务端处理', '');
        return;
      }

      if (result?.ok) {
        this._setStatus(result.message || '验证通过', 'ok');
        this.dispatchEvent(new CustomEvent('verify-success', { detail: result, bubbles: true, composed: true }));
      } else {
        this._setStatus(result?.message || '验证码错误或已过期', 'err');
        this.dispatchEvent(new CustomEvent('verify-error', { detail: result, bubbles: true, composed: true }));
      }
    } catch (err) {
      const msg = err?.message || '验证请求失败';
      this._setStatus(msg, 'err');
      this.dispatchEvent(new CustomEvent('verify-error', { detail: { ok: false, message: msg }, bubbles: true, composed: true }));
    } finally {
      this._busy = false;
      this._updateBusy();
    }
  }

  _updateBusy() {
    const btn = this.shadowRoot?.querySelector('button[type="submit"]');
    if (btn) btn.disabled = this._busy;
  }

  _render() {
    if (!this.shadowRoot) return;
    const title = this.getAttribute('title') || 'Verify 动态验证';
    const desc = this.getAttribute('description') || '使用 Verify 离线验证器输入当前 6 位动态验证码';
    const pairingUri = this.getAttribute('pairing-uri') || '';
    const checkCode = this.getAttribute('check-code') || '';
    const buttonLabel = this.getAttribute('button-label') || '验证';

    let qrHtml = '';
    if (pairingUri) {
      try {
        qrHtml = renderQrSvg(pairingUri, { quietZone: 2, moduleSize: 5 });
      } catch {
        qrHtml = '';
      }
    }

    const safeHref = /^(kotp|offotp|otpauth):\/\//i.test(pairingUri) ? pairingUri : '';

    this.shadowRoot.innerHTML = `
      <style>${STYLES}</style>
      <div class="card">
        <h3 class="title"></h3>
        <p class="desc"></p>
        ${
          pairingUri
            ? `<div class="pair-box">
                 ${qrHtml ? `<div class="qr">${qrHtml}</div>` : ''}
                 ${checkCode ? `<div class="check-code">核对码 <strong></strong></div>` : ''}
                 ${safeHref ? `<a class="deep-link">在 Verify 中一键添加</a>` : ''}
               </div>`
            : ''
        }
        <form class="form" novalidate>
          <input type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" aria-label="6 位动态验证码" />
          <button type="submit"></button>
        </form>
        <div class="status ${this._statusKind}"></div>
      </div>
    `;

    this.shadowRoot.querySelector('.title').textContent = title;
    this.shadowRoot.querySelector('.desc').textContent = desc;
    this.shadowRoot.querySelector('button[type="submit"]').textContent = buttonLabel;
    this.shadowRoot.querySelector('.status').textContent = this._statusText;
    if (checkCode) {
      const strong = this.shadowRoot.querySelector('.check-code strong');
      if (strong) strong.textContent = checkCode;
    }
    if (safeHref) {
      const link = this.shadowRoot.querySelector('.deep-link');
      if (link) link.setAttribute('href', safeHref);
    }

    const form = this.shadowRoot.querySelector('form');
    const input = this.shadowRoot.querySelector('input');
    input.addEventListener('input', () => {
      input.value = input.value.replace(/\D+/g, '').slice(0, 6);
    });
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      this._handleSubmit(input.value);
    });
  }
}

if (typeof customElements !== 'undefined' && !customElements.get('verify-widget')) {
  customElements.define('verify-widget', VerifyWidgetElement);
}
