#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  KotpError,
  VerifyGate,
  generateOtp,
  generateV1Key,
  parseInputOrUri,
  parseKey,
  verifyWindow,
} from './kotp-core.mjs';
import { renderQrSvg } from './qr-svg.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = process.argv[2] || path.resolve(__dirname, '../../docs/kotp-test-vectors.json');
const doc = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

// 1. 13 positive vectors + RFC 6238 divergence assertions
for (const vec of doc.positiveVectors) {
  const kcfg = doc.keys[vec.keyRef];
  const key = await parseKey(kcfg.encoded, { allowAnyVersion: vec.allowAnyVersion });
  assert.equal(key.fingerprint, kcfg.fingerprint, `FP mismatch on ${vec.id}`);
  if (kcfg.keyId) assert.equal(key.keyId, kcfg.keyId, `keyId mismatch on ${vec.id}`);
  const { code } = await generateOtp(key, vec.unixSec);
  assert.equal(code, vec.expectedOtp, `OTP mismatch on ${vec.id}`);
  assert.notEqual(code, vec.rfc6238Sha1, `${vec.id} must diverge from RFC6238 SHA1`);
  assert.notEqual(code, vec.rfc6238Sha256, `${vec.id} must diverge from RFC6238 SHA256`);
}

// 2. ±1 window checks
const wc = doc.windowVerificationChecks;
const wkey = await parseKey(doc.keys[wc.keyRef].encoded);
for (const item of wc.accepts) {
  const res = await verifyWindow(wkey, item.code, wc.baseUnixSec);
  assert.equal(res.matched, true);
  assert.equal(res.offsetSteps, item.expectedOffset);
}
for (const item of wc.rejects) {
  const { code } = await generateOtp(wkey, item.unixSecOfCode);
  const res = await verifyWindow(wkey, code, wc.baseUnixSec);
  assert.equal(res.matched, false);
}

// 3. 4 negative vectors
for (const neg of doc.negativeVectors) {
  await assert.rejects(
    async () => {
      if (neg.kind === 'INVALID_TIMESTAMP') {
        const k = await parseKey(doc.keys[neg.keyRef].encoded);
        await generateOtp(k, neg.unixSec);
      } else {
        await parseKey(neg.input);
      }
    },
    (err) => err instanceof KotpError && err.code === neg.expectedError,
    `Expected ${neg.expectedError} on ${neg.id}`
  );
}

// 4. Key generation, URI round-trip, offline QR SVG, anti-replay & clock rollback
const fresh = await generateV1Key();
const uri = fresh.toPairingUri('WebPortal');
const parsed = await parseInputOrUri(uri);
assert.equal(parsed.key.keyId, fresh.keyId);
assert.equal(parsed.suggestedLabel, 'WebPortal');
const svg = renderQrSvg(uri);
assert.ok(svg.startsWith('<svg') && svg.includes('</svg>'));

const gate = new VerifyGate();
const t0 = 1797936000;
const { code: otp0 } = await generateOtp(fresh, t0);
const r1 = await gate.verifyAndConsume(fresh, otp0, t0);
assert.equal(r1.ok, true);
const r2 = await gate.verifyAndConsume(fresh, otp0, t0 + 1);
assert.equal(r2.ok, false);
assert.equal(r2.reason, 'ERR_REPLAY');
const r3 = await gate.verifyAndConsume(fresh, otp0, t0 - 10);
assert.equal(r3.ok, false);
assert.equal(r3.reason, 'ERR_CLOCK_ROLLBACK');

console.log('JS_SDK_SELF_TEST_PASS: 13 positive + 4 negative + window + anti-replay + QR SVG passed');
