export interface KotpKey {
  readonly version: number;
  readonly issuerTag: Uint8Array;
  readonly masterSecret: Uint8Array;
  readonly checksum: Uint8Array;
  readonly keyId: string;
  readonly fingerprint: string;
  readonly encoded: string;
  toPairingUri(label?: string): string;
}

export interface GeneratedOtp {
  code: string;
  counter: number;
  remainingSeconds: number;
}

export interface WindowVerifyResult {
  matched: boolean;
  matchedCounter: number | null;
  offsetSteps: number | null;
}

export interface GateVerifyResult {
  ok: boolean;
  reason: string;
  message: string;
  matchedCounter?: number;
  offsetSteps?: number;
  warning?: string | null;
}

export interface VerifyGateOptions {
  minValidUtcSec?: number;
  maxFailures?: number;
  cooldownSeconds?: number;
  initialState?: VerifyGateState | null;
}

export interface VerifyGateState {
  maxSeenUtcSec: number | null;
  keys: Record<
    string,
    {
      lastAcceptedCounter: number | null;
      recentOffsets: number[];
      failedAttempts: number;
      lockoutUntilUtc: number;
    }
  >;
}

export declare const KOTP_SPEC: Readonly<{
  VERSION_V1: number;
  STEP_SECONDS: number;
  DIGITS: number;
  MODULUS: number;
  BODY_BYTES: number;
  PAYLOAD_BYTES: number;
  ENCODED_LENGTH: number;
  MAX_LABEL_LENGTH: number;
  MIN_VALID_VERIFIER_UTC_SEC: number;
}>;

export declare class KotpError extends Error {
  code: string;
  userMessage: string;
  constructor(code: string, message: string);
}

export declare function crockfordEncodeGrouped(bytes: Uint8Array): string;
export declare function crockfordDecodeStrict(input: string, expectedBytes?: number): Uint8Array;
export declare function buildPairingUri(encodedKey: string, label?: string): string;
export declare function generateV1Key(issuerTag?: Uint8Array | null): Promise<KotpKey>;
export declare function parseKey(encoded: string, options?: { allowAnyVersion?: boolean }): Promise<KotpKey>;
export declare function parseInputOrUri(rawInput: string): Promise<{ key: KotpKey; suggestedLabel: string | null }>;
export declare function generateForCounter(key: KotpKey, counter: number | bigint): Promise<string>;
export declare function generateOtp(key: KotpKey, utcUnixSec?: number): Promise<GeneratedOtp>;
export declare function verifyWindow(key: KotpKey, candidateCode: string, utcUnixSec?: number): Promise<WindowVerifyResult>;

export declare class VerifyGate {
  constructor(options?: VerifyGateOptions);
  exportState(): VerifyGateState;
  verifyAndConsume(key: KotpKey, candidateCode: string, nowUtcSec?: number): Promise<GateVerifyResult>;
}
