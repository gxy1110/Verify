#!/usr/bin/env python3
"""
Verify KOTP (OFFOTP-V1) 零依赖 Python 验证核心（Python 3.9+ 标准库）。

运行 13+4 固化向量自检：
  python sdk/python/kotp_verifier.py --self-test docs/kotp-test-vectors.json
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import quote, unquote, urlparse

PROTOCOL_VERSION_V1 = 0x01
STEP_SECONDS = 30
DIGITS = 6
MODULUS = 1_000_000
BODY_BYTES = 26
PAYLOAD_BYTES = 30
ENCODED_KEY_LENGTH = 48
MIN_VALID_VERIFIER_UTC_SEC = 1767225600  # 2026-01-01T00:00:00Z

KEY_CHK_PREFIX = b"OFFOTP-KEY-CHK|"
KEY_FP_PREFIX = b"OFFOTP-KEY-FP|"
HKDF_SALT = b"OFFOTP-V1-HKDF-SALT-2026"
HKDF_PREFIX = b"OFFOTP-V1-SUBKEY|"
MAC_PREFIX = b"OFFOTP-V1-MAC|"
MIX_PREFIX = b"OFFOTP-V1-MIX|"

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DECODE_MAP = {ch: idx for idx, ch in enumerate(ALPHABET)}


class KotpError(ValueError):
    """脱敏错误类型：严禁在错误消息中拼接原始密钥或动态码。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def crockford_encode_grouped(data: bytes) -> str:
    if len(data) % 5 != 0:
        raise ValueError("Payload length must be divisible by 5")
    out: list[str] = []
    buf = 0
    bits = 0
    count = 0
    for b in data:
        buf = (buf << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            if count > 0 and count % 4 == 0:
                out.append("-")
            out.append(ALPHABET[(buf >> bits) & 0x1F])
            count += 1
    return "".join(out)


def crockford_decode_strict(text: str, expected_bytes: int = PAYLOAD_BYTES) -> bytes:
    expected_chars = (expected_bytes * 8) // 5
    norm: list[str] = []
    for ch in text:
        if ch in " \t\r\n-_":
            continue
        if ord(ch) >= 128:
            raise KotpError("E_FMT_CHAR", "密钥包含非法非 ASCII 字符")
        up = ch.upper()
        if up == "O":
            up = "0"
        elif up in ("I", "L"):
            up = "1"
        if up not in DECODE_MAP:
            raise KotpError("E_FMT_CHAR", "密钥包含非法字符（例如禁用字母 U）")
        norm.append(up)
    if len(norm) != expected_chars:
        raise KotpError("E_FMT_LEN", f"归一化后长度必须为 {expected_chars} 字符")

    out = bytearray()
    buf = 0
    bits = 0
    for ch in norm:
        buf = (buf << 5) | DECODE_MAP[ch]
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((buf >> bits) & 0xFF)
    return bytes(out)


@dataclass(frozen=True)
class KotpKey:
    version: int
    issuer_tag: bytes
    master_secret: bytes
    checksum: bytes
    key_id: str
    fingerprint: str

    def __repr__(self) -> str:
        return f"KotpKey(v={self.version}, key_id={self.key_id}, fp={self.fingerprint})"

    def to_encoded_string(self) -> str:
        raw = bytes([self.version]) + self.issuer_tag + self.master_secret + self.checksum
        return crockford_encode_grouped(raw)

    def to_pairing_uri(self, label: Optional[str] = None) -> str:
        key_str = self.to_encoded_string()
        clean = (label or "").strip()[:64]
        if not clean:
            return f"kotp://v1?k={key_str}"
        return f"kotp://v1?k={key_str}&label={quote(clean, safe='')}"


def _compute_checksum(body: bytes) -> bytes:
    return hashlib.sha256(KEY_CHK_PREFIX + body).digest()[:4]


def _compute_identity(body: bytes) -> tuple[str, str]:
    digest = hashlib.sha256(KEY_FP_PREFIX + body).digest()
    return digest[:16].hex(), crockford_encode_grouped(digest[:5])


def generate_v1_key(issuer_tag: Optional[bytes] = None) -> KotpKey:
    tag = issuer_tag if issuer_tag is not None else secrets.token_bytes(5)
    if len(tag) != 5:
        raise ValueError("issuer_tag must be 5 bytes")
    secret = secrets.token_bytes(20)
    body = bytes([PROTOCOL_VERSION_V1]) + tag + secret
    chk = _compute_checksum(body)
    key_id, fp = _compute_identity(body)
    return KotpKey(PROTOCOL_VERSION_V1, tag, secret, chk, key_id, fp)


def parse_key(encoded: str, *, allow_any_version: bool = False) -> KotpKey:
    raw = crockford_decode_strict(encoded, PAYLOAD_BYTES)
    version = raw[0]
    body = raw[:BODY_BYTES]
    provided_chk = raw[BODY_BYTES:]
    expected_chk = _compute_checksum(body)
    if not hmac.compare_digest(provided_chk, expected_chk):
        raise KotpError("E_CHK_FAIL", "密钥校验码不匹配")
    if not allow_any_version and version != PROTOCOL_VERSION_V1:
        raise KotpError("E_VER_UNSUP", "不支持的密钥协议版本，仅支持 V1")
    key_id, fp = _compute_identity(body)
    return KotpKey(version, raw[1:6], raw[6:26], provided_chk, key_id, fp)


def parse_input_or_uri(raw_input: str) -> tuple[KotpKey, Optional[str]]:
    text = raw_input.strip()
    if "://" not in text:
        return parse_key(text), None
    u = urlparse(text)
    if u.scheme.lower() not in ("offotp", "kotp") or u.netloc.lower() != "v1" or not u.query:
        raise KotpError("E_URI_FMT", "无效的配对链接格式")
    key_param: Optional[str] = None
    label_param: Optional[str] = None
    for part in u.query.split("&"):
        if not part:
            continue
        if "=" not in part:
            raise KotpError("E_URI_FMT", "URI 参数格式无效")
        k, v = part.split("=", 1)
        val = unquote(v)
        if k == "k":
            key_param = val
        elif k == "label":
            label_param = val.strip()[:64]
        else:
            raise KotpError("E_URI_FMT", "URI 包含未支持的参数")
    if not key_param:
        raise KotpError("E_URI_FMT", "URI 缺少密钥参数")
    return parse_key(key_param), label_param


def generate_for_counter(key: KotpKey, counter: int) -> str:
    if counter < 0:
        raise KotpError("E_TIME_NEG", "时间戳不得为负数")
    ver_byte = bytes([key.version])
    prk = hmac.new(HKDF_SALT, key.master_secret, hashlib.sha256).digest()
    subkey = hmac.new(prk, HKDF_PREFIX + ver_byte + key.issuer_tag + b"\x01", hashlib.sha256).digest()
    counter_be = struct.pack(">Q", counter)
    mac_out = hmac.new(subkey, MAC_PREFIX + ver_byte + key.issuer_tag + counter_be, hashlib.sha256).digest()
    digest = hashlib.sha256(MIX_PREFIX + mac_out + counter_be).digest()
    offset = digest[31] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    return f"{binary % MODULUS:06d}"


def generate_otp(key: KotpKey, utc_unix_sec: int) -> tuple[str, int]:
    if utc_unix_sec < 0:
        raise KotpError("E_TIME_NEG", "UTC 时间戳不得为负数")
    counter = utc_unix_sec // STEP_SECONDS
    return generate_for_counter(key, counter), counter


def verify_window(key: KotpKey, candidate_code: str, utc_unix_sec: int) -> tuple[bool, Optional[int], Optional[int]]:
    """全量常量时间评估 [-1, 0, +1] 三个时间片（绝不早停短路）。"""
    if utc_unix_sec < 0:
        raise KotpError("E_TIME_NEG", "UTC 时间戳不得为负数")
    cleaned = candidate_code.strip().replace(" ", "")
    if len(cleaned) != DIGITS or not cleaned.isascii() or not cleaned.isdigit():
        raise KotpError("E_OTP_FMT", "动态验证码必须为 6 位数字")

    current_counter = utc_unix_sec // STEP_SECONDS
    any_match = False
    hit_counter: Optional[int] = None
    hit_offset: Optional[int] = None

    for delta in (-1, 0, 1):
        target = current_counter + delta
        if target < 0:
            continue
        expected = generate_for_counter(key, target)
        eq = hmac.compare_digest(expected.encode("ascii"), cleaned.encode("ascii"))
        if eq and not any_match:
            any_match = True
            hit_counter = target
            hit_offset = delta

    return any_match, hit_counter, hit_offset


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    matched_counter: Optional[int] = None
    offset_steps: Optional[int] = None
    warning: Optional[str] = None


class FileBackedKotpGate:
    """轻量防重放与时钟回拨门禁（支持本地 JSON 状态原子持久化）。"""

    def __init__(self, state_file: Path, min_valid_utc: int = MIN_VALID_VERIFIER_UTC_SEC) -> None:
        self.state_file = state_file
        self.min_valid_utc = min_valid_utc

    def _load_state(self) -> dict:
        if not self.state_file.exists():
            return {"maxSeenUtcSec": None, "keys": {}}
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def _save_state(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.state_file)

    def verify_and_consume(self, key: KotpKey, candidate_code: str, now_utc_sec: Optional[int] = None) -> VerifyResult:
        now = int(time.time()) if now_utc_sec is None else now_utc_sec
        state = self._load_state()
        max_seen = state.get("maxSeenUtcSec")

        if now < self.min_valid_utc:
            return VerifyResult(False, "ERR_CLOCK_ROLLBACK")
        if max_seen is not None and now < int(max_seen) - 2:
            return VerifyResult(False, "ERR_CLOCK_ROLLBACK")

        state["maxSeenUtcSec"] = max(now, int(max_seen)) if max_seen is not None else now
        matched, counter, offset = verify_window(key, candidate_code, now)
        if not matched or counter is None:
            self._save_state(state)
            return VerifyResult(False, "ERR_OTP_MISMATCH")

        key_state = state["keys"].setdefault(key.key_id, {"lastAcceptedCounter": None, "recentOffsets": []})
        last_counter = key_state.get("lastAcceptedCounter")
        if last_counter is not None and counter <= int(last_counter):
            self._save_state(state)
            return VerifyResult(False, "ERR_REPLAY")

        key_state["lastAcceptedCounter"] = counter
        offsets = list(key_state.get("recentOffsets", [])) + [offset]
        key_state["recentOffsets"] = offsets[-5:]
        self._save_state(state)

        warn = None
        if len(key_state["recentOffsets"]) == 5:
            if all(o == 1 for o in key_state["recentOffsets"]):
                warn = "WARN_POSSIBLE_DRIFT_BEHIND"
            elif all(o == -1 for o in key_state["recentOffsets"]):
                warn = "WARN_POSSIBLE_DRIFT_AHEAD"

        return VerifyResult(True, "OK", counter, offset, warn)


def run_self_test(vectors_path: Path) -> None:
    doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    keys_cfg = doc["keys"]

    for vec in doc["positiveVectors"]:
        kcfg = keys_cfg[vec["keyRef"]]
        key = parse_key(kcfg["encoded"], allow_any_version=vec["allowAnyVersion"])
        assert key.fingerprint == kcfg["fingerprint"], f"FP mismatch on {vec['id']}"
        if "keyId" in kcfg:
            assert key.key_id == kcfg["keyId"], f"keyId mismatch on {vec['id']}"
        otp, _ = generate_otp(key, vec["unixSec"])
        assert otp == vec["expectedOtp"], f"{vec['id']} got {otp} expected {vec['expectedOtp']}"
        assert otp != vec["rfc6238Sha1"] and otp != vec["rfc6238Sha256"], f"{vec['id']} matched RFC 6238!"

    wc = doc["windowVerificationChecks"]
    wkey = parse_key(keys_cfg[wc["keyRef"]]["encoded"])
    for item in wc["accepts"]:
        ok, _, off = verify_window(wkey, item["code"], wc["baseUnixSec"])
        assert ok and off == item["expectedOffset"], f"Window accept failed: {item}"
    for item in wc["rejects"]:
        code, _ = generate_otp(wkey, item["unixSecOfCode"])
        ok, _, _ = verify_window(wkey, code, wc["baseUnixSec"])
        assert not ok, f"Window reject failed: {item}"

    for neg in doc["negativeVectors"]:
        try:
            if neg["kind"] == "INVALID_TIMESTAMP":
                generate_otp(parse_key(keys_cfg[neg["keyRef"]]["encoded"]), neg["unixSec"])
            else:
                parse_key(neg["input"])
            raise AssertionError(f"{neg['id']} should have failed")
        except KotpError as err:
            assert err.code == neg["expectedError"], f"{neg['id']} got {err.code} expected {neg['expectedError']}"

    print("PYTHON_SDK_SELF_TEST_PASS: 13 positive + 4 negative + window checks passed")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--self-test":
        run_self_test(Path(sys.argv[2]))
    else:
        print("Usage: python kotp_verifier.py --self-test <path/to/kotp-test-vectors.json>")
