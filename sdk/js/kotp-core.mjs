/**
 * Verify KOTP (OFFOTP-V1) 通用零依赖核心（同时兼容现代浏览器与 Node.js 18+ WebCrypto）。
 * 算法与 Kotlin :core 逐字节一致：
 *   - 30 字节载荷 = 1B version(0x01) || 5B issuer_tag || 20B master_secret || 4B SHA-256 checksum
 *   - 48 字符 Crockford Base32（零填充位），归一化 O->0, I/L->1，拒绝 U
 *   - HKDF-SHA256 -> 64-bit BE counter -> HMAC-SHA256 -> 二次域绑定 SHA-256 混合 -> 31-bit 截断 -> 6 位码
 */

export const KOTP_SPEC = Object.freeze({
  VERSION_V1: 0x01,
  STEP_SECONDS: 30,
  DIGITS: 6,
  MODULUS: 1_000_000,
  BODY_BYTES: 26,
  PAYLOAD_BYTES: 30,
  ENCODED_LENGTH: 48,
  MAX_LABEL_LENGTH: 64,
  MIN_VALID_VERIFIER_UTC_SEC: 1767225600, // 2026-01-01T00:00:00Z
});

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const DECODE_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  DECODE_MAP[ALPHABET.charCodeAt(i)] = i;
}

const KEY_CHK_PREFIX = asciiBytes('OFFOTP-KEY-CHK|');
const KEY_FP_PREFIX = asciiBytes('OFFOTP-KEY-FP|');
const HKDF_SALT = asciiBytes('OFFOTP-V1-HKDF-SALT-2026');
const HKDF_PREFIX = asciiBytes('OFFOTP-V1-SUBKEY|');
const MAC_PREFIX = asciiBytes('OFFOTP-V1-MAC|');
const MIX_PREFIX = asciiBytes('OFFOTP-V1-MIX|');

export class KotpError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'KotpError';
    this.code = code;
    this.userMessage = message;
  }
}

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new KotpError('E_CRYPTO_UNAVAIL', '当前运行环境不支持 WebCrypto (crypto.subtle)');
  }
  return c;
}

function asciiBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0x7f;
  return out;
}

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function toHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

function constantTimeEquals(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256(bytes) {
  const digest = await getCrypto().subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

async function hmacSha256(keyBytes, dataBytes) {
  const subtle = getCrypto().subtle;
  const cryptoKey = await subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await subtle.sign('HMAC', cryptoKey, dataBytes);
  return new Uint8Array(sig);
}

export function crockfordEncodeGrouped(bytes) {
  if (bytes.length % 5 !== 0) {
    throw new KotpError('E_FMT_LEN', '编码字节长度必须为 5 的倍数');
  }
  let out = '';
  let bitBuf = 0;
  let bits = 0;
  let count = 0;
  for (let i = 0; i < bytes.length; i++) {
    bitBuf = (bitBuf << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      if (count > 0 && count % 4 === 0) out += '-';
      out += ALPHABET[(bitBuf >>> bits) & 0x1f];
      count++;
    }
  }
  return out;
}

export function crockfordDecodeStrict(input, expectedBytes = KOTP_SPEC.PAYLOAD_BYTES) {
  const expectedChars = (expectedBytes * 8) / 5;
  const norm = [];
  const text = String(input);
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '-' || ch === '_') {
      continue;
    }
    const code = text.charCodeAt(i);
    if (code >= 128) {
      throw new KotpError('E_FMT_CHAR', '密钥包含非法非 ASCII 字符');
    }
    let up = ch.toUpperCase();
    if (up === 'O') up = '0';
    else if (up === 'I' || up === 'L') up = '1';
    const val = DECODE_MAP[up.charCodeAt(0)];
    if (val < 0) {
      throw new KotpError('E_FMT_CHAR', '密钥包含非法字符（例如禁用字母 U）');
    }
    norm.push(val);
  }
  if (norm.length !== expectedChars) {
    throw new KotpError('E_FMT_LEN', `归一化后长度必须为 ${expectedChars} 字符`);
  }
  const out = new Uint8Array(expectedBytes);
  let bitBuf = 0;
  let bits = 0;
  let pos = 0;
  for (let i = 0; i < norm.length; i++) {
    bitBuf = (bitBuf << 5) | norm[i];
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = (bitBuf >>> bits) & 0xff;
    }
  }
  return out;
}

async function computeChecksum(body) {
  const digest = await sha256(concatBytes(KEY_CHK_PREFIX, body));
  return digest.slice(0, 4);
}

async function computeIdentity(body) {
  const digest = await sha256(concatBytes(KEY_FP_PREFIX, body));
  return {
    keyId: toHex(digest.slice(0, 16)),
    fingerprint: crockfordEncodeGrouped(digest.slice(0, 5)),
  };
}

/** 构造 Verify 可识别的配对 URI（可用于二维码与网页一键唤起按钮） */
export function buildPairingUri(encodedKey, label = '') {
  const cleanLabel = String(label || '').trim().slice(0, KOTP_SPEC.MAX_LABEL_LENGTH);
  if (!cleanLabel) return `kotp://v1?k=${encodedKey}`;
  return `kotp://v1?k=${encodedKey}&label=${encodeURIComponent(cleanLabel)}`;
}

/** 离线生成新的 V1 密钥载荷 */
export async function generateV1Key(issuerTag = null) {
  const cryptoApi = getCrypto();
  const tag = issuerTag ? new Uint8Array(issuerTag) : new Uint8Array(5);
  if (tag.length !== 5) {
    throw new KotpError('E_FMT_LEN', 'issuerTag 必须为 5 字节');
  }
  if (!issuerTag) cryptoApi.getRandomValues(tag);

  const masterSecret = new Uint8Array(20);
  cryptoApi.getRandomValues(masterSecret);

  const body = new Uint8Array(KOTP_SPEC.BODY_BYTES);
  body[0] = KOTP_SPEC.VERSION_V1;
  body.set(tag, 1);
  body.set(masterSecret, 6);

  const checksum = await computeChecksum(body);
  const { keyId, fingerprint } = await computeIdentity(body);
  const full = concatBytes(body, checksum);
  const encoded = crockfordEncodeGrouped(full);

  return Object.freeze({
    version: KOTP_SPEC.VERSION_V1,
    issuerTag: tag,
    masterSecret,
    checksum,
    keyId,
    fingerprint,
    encoded,
    toPairingUri: (label = '') => buildPairingUri(encoded, label),
  });
}

/** 解析并校验 48 字符 Crockford Base32 密钥 */
export async function parseKey(encoded, { allowAnyVersion = false } = {}) {
  const raw = crockfordDecodeStrict(encoded, KOTP_SPEC.PAYLOAD_BYTES);
  const version = raw[0];
  const body = raw.slice(0, KOTP_SPEC.BODY_BYTES);
  const providedChk = raw.slice(KOTP_SPEC.BODY_BYTES);
  const expectedChk = await computeChecksum(body);

  if (!constantTimeEquals(providedChk, expectedChk)) {
    throw new KotpError('E_CHK_FAIL', '密钥校验码不匹配');
  }
  if (!allowAnyVersion && version !== KOTP_SPEC.VERSION_V1) {
    throw new KotpError('E_VER_UNSUP', '不支持的密钥协议版本，仅支持 V1');
  }

  const { keyId, fingerprint } = await computeIdentity(body);
  const canonical = crockfordEncodeGrouped(raw);

  return Object.freeze({
    version,
    issuerTag: raw.slice(1, 6),
    masterSecret: raw.slice(6, 26),
    checksum: providedChk,
    keyId,
    fingerprint,
    encoded: canonical,
    toPairingUri: (label = '') => buildPairingUri(canonical, label),
  });
}

/** 解析纯密钥或 kotp://v1 / offotp://v1 URI */
export async function parseInputOrUri(rawInput) {
  const text = String(rawInput || '').trim();
  if (!text.includes('://')) {
    return { key: await parseKey(text), suggestedLabel: null };
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(text);
  } catch {
    throw new KotpError('E_URI_FMT', '无效的配对链接格式');
  }
  const scheme = parsedUrl.protocol.replace(/:$/, '').toLowerCase();
  const host = parsedUrl.hostname.toLowerCase();
  if ((scheme !== 'kotp' && scheme !== 'offotp') || host !== 'v1') {
    throw new KotpError('E_URI_FMT', '仅支持 kotp://v1 或 offotp://v1 载荷');
  }
  let keyParam = null;
  let labelParam = null;
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    if (k === 'k') keyParam = v;
    else if (k === 'label') labelParam = v.trim().slice(0, KOTP_SPEC.MAX_LABEL_LENGTH);
    else throw new KotpError('E_URI_FMT', '配对链接包含未支持的参数');
  }
  if (!keyParam) {
    throw new KotpError('E_URI_FMT', '配对链接缺少密钥参数');
  }
  return { key: await parseKey(keyParam), suggestedLabel: labelParam };
}

function uint64BigEndian(counterBigInt) {
  const out = new Uint8Array(8);
  let v = counterBigInt;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export async function generateForCounter(key, counter) {
  const c = BigInt(counter);
  if (c < 0n) {
    throw new KotpError('E_TIME_NEG', '时间戳不得为负数');
  }
  const verByte = new Uint8Array([key.version]);
  const prk = await hmacSha256(HKDF_SALT, key.masterSecret);
  const subkey = await hmacSha256(
    prk,
    concatBytes(HKDF_PREFIX, verByte, key.issuerTag, new Uint8Array([0x01]))
  );
  const counterBe = uint64BigEndian(c);
  const macOut = await hmacSha256(
    subkey,
    concatBytes(MAC_PREFIX, verByte, key.issuerTag, counterBe)
  );
  const digest = await sha256(concatBytes(MIX_PREFIX, macOut, counterBe));
  const offset = digest[31] & 0x0f;
  const binary =
    (((digest[offset] & 0x7f) << 24) |
      (digest[offset + 1] << 16) |
      (digest[offset + 2] << 8) |
      digest[offset + 3]) >>> 0;
  return String(binary % KOTP_SPEC.MODULUS).padStart(KOTP_SPEC.DIGITS, '0');
}

export async function generateOtp(key, utcUnixSec = Math.floor(Date.now() / 1000)) {
  const ts = BigInt(utcUnixSec);
  if (ts < 0n) {
    throw new KotpError('E_TIME_NEG', 'UTC 时间戳不得为负数');
  }
  const step = BigInt(KOTP_SPEC.STEP_SECONDS);
  const counter = ts / step;
  const elapsed = Number(ts % step);
  const code = await generateForCounter(key, counter);
  return {
    code,
    counter: Number(counter),
    remainingSeconds: KOTP_SPEC.STEP_SECONDS - elapsed,
  };
}

/**
 * 常量时间全量评估 [-1, 0, +1] 三个时间片（绝不早停短路）。
 */
export async function verifyWindow(key, candidateCode, utcUnixSec = Math.floor(Date.now() / 1000)) {
  const ts = BigInt(utcUnixSec);
  if (ts < 0n) {
    throw new KotpError('E_TIME_NEG', 'UTC 时间戳不得为负数');
  }
  const cleaned = String(candidateCode || '').trim().replace(/\s+/g, '');
  if (!/^[0-9]{6}$/.test(cleaned)) {
    throw new KotpError('E_OTP_FMT', '动态验证码必须为 6 位数字');
  }
  const candBytes = asciiBytes(cleaned);
  const currentCounter = ts / BigInt(KOTP_SPEC.STEP_SECONDS);

  let matched = false;
  let matchedCounter = null;
  let offsetSteps = null;

  for (const delta of [-1n, 0n, 1n]) {
    const target = currentCounter + delta;
    if (target < 0n) continue;
    const expected = await generateForCounter(key, target);
    const eq = constantTimeEquals(asciiBytes(expected), candBytes);
    if (eq && !matched) {
      matched = true;
      matchedCounter = Number(target);
      offsetSteps = Number(delta);
    }
  }

  return { matched, matchedCounter, offsetSteps };
}

/**
 * 轻量验证门禁状态机：严格单调防重放 + 时钟回拨阻断 + 连续失败冷却限流。
 * 可通过 loadState / saveState 接入数据库、文件或 localStorage。
 */
export class VerifyGate {
  constructor({
    minValidUtcSec = KOTP_SPEC.MIN_VALID_VERIFIER_UTC_SEC,
    maxFailures = 5,
    cooldownSeconds = 60,
    initialState = null,
  } = {}) {
    this.minValidUtcSec = minValidUtcSec;
    this.maxFailures = maxFailures;
    this.cooldownSeconds = cooldownSeconds;
    this.state = initialState
      ? structuredClone(initialState)
      : { maxSeenUtcSec: null, keys: {} };
  }

  exportState() {
    return structuredClone(this.state);
  }

  async verifyAndConsume(key, candidateCode, nowUtcSec = Math.floor(Date.now() / 1000)) {
    if (nowUtcSec < this.minValidUtcSec) {
      return { ok: false, reason: 'ERR_CLOCK_ROLLBACK', message: '本机时间异常，请校准系统时间' };
    }
    if (this.state.maxSeenUtcSec !== null && nowUtcSec < this.state.maxSeenUtcSec - 2) {
      return { ok: false, reason: 'ERR_CLOCK_ROLLBACK', message: '检测到系统时间回拨，已拒绝验证' };
    }
    this.state.maxSeenUtcSec =
      this.state.maxSeenUtcSec === null ? nowUtcSec : Math.max(this.state.maxSeenUtcSec, nowUtcSec);

    const kstate = (this.state.keys[key.keyId] ??= {
      lastAcceptedCounter: null,
      recentOffsets: [],
      failedAttempts: 0,
      lockoutUntilUtc: 0,
    });

    if (kstate.lockoutUntilUtc && nowUtcSec < kstate.lockoutUntilUtc) {
      const wait = kstate.lockoutUntilUtc - nowUtcSec;
      return { ok: false, reason: 'ERR_LOCKED_OUT', message: `尝试次数过多，请 ${wait} 秒后再试` };
    }

    let win;
    try {
      win = await verifyWindow(key, candidateCode, nowUtcSec);
    } catch (err) {
      return { ok: false, reason: err.code || 'E_OTP_FMT', message: err.userMessage || err.message };
    }

    if (!win.matched || win.matchedCounter === null) {
      kstate.failedAttempts = (kstate.failedAttempts || 0) + 1;
      if (kstate.failedAttempts >= this.maxFailures) {
        kstate.lockoutUntilUtc = nowUtcSec + this.cooldownSeconds;
        kstate.failedAttempts = 0;
        return {
          ok: false,
          reason: 'ERR_LOCKED_OUT',
          message: `连续验证失败，已暂停验证 ${this.cooldownSeconds} 秒`,
        };
      }
      return { ok: false, reason: 'ERR_OTP_MISMATCH', message: '验证码错误或已过期' };
    }

    if (kstate.lastAcceptedCounter !== null && win.matchedCounter <= kstate.lastAcceptedCounter) {
      return { ok: false, reason: 'ERR_REPLAY', message: '该验证码已被使用，请等待下一组' };
    }

    kstate.lastAcceptedCounter = win.matchedCounter;
    kstate.failedAttempts = 0;
    kstate.lockoutUntilUtc = 0;
    kstate.recentOffsets = [...(kstate.recentOffsets || []), win.offsetSteps].slice(-5);

    let warning = null;
    if (kstate.recentOffsets.length === 5) {
      if (kstate.recentOffsets.every((o) => o === 1)) {
        warning = 'WARN_POSSIBLE_DRIFT_BEHIND';
      } else if (kstate.recentOffsets.every((o) => o === -1)) {
        warning = 'WARN_POSSIBLE_DRIFT_AHEAD';
      }
    }

    return {
      ok: true,
      reason: 'OK',
      message: '验证通过',
      matchedCounter: win.matchedCounter,
      offsetSteps: win.offsetSteps,
      warning,
    };
  }
}
