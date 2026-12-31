// Package kotp implements a zero-dependency Verify KOTP (OFFOTP-V1) verifier using Go stdlib only.
package kotp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	ProtocolVersionV1      byte  = 0x01
	StepSeconds            int64 = 30
	Digits                       = 6
	Modulus                      = 1_000_000
	BodyBytes                    = 26
	PayloadBytes                 = 30
	MinValidVerifierUtcSec int64 = 1767225600 // 2026-01-01T00:00:00Z
)

var (
	keyChkPrefix = []byte("OFFOTP-KEY-CHK|")
	keyFpPrefix  = []byte("OFFOTP-KEY-FP|")
	hkdfSalt     = []byte("OFFOTP-V1-HKDF-SALT-2026")
	hkdfPrefix   = []byte("OFFOTP-V1-SUBKEY|")
	macPrefix    = []byte("OFFOTP-V1-MAC|")
	mixPrefix    = []byte("OFFOTP-V1-MIX|")

	ErrInvalidChar      = errors.New("E_FMT_CHAR: invalid character in KOTP key")
	ErrInvalidLength    = errors.New("E_FMT_LEN: normalized key length must be 48")
	ErrChecksumMismatch = errors.New("E_CHK_FAIL: checksum mismatch")
	ErrUnsupportedVer   = errors.New("E_VER_UNSUP: unsupported protocol version")
	ErrInvalidTimestamp = errors.New("E_TIME_NEG: timestamp must be non-negative")
	ErrInvalidOtpFormat = errors.New("E_OTP_FMT: OTP must be 6 ASCII digits")
	ErrClockRollback    = errors.New("ERR_CLOCK_ROLLBACK: verifier clock rollback detected")
	ErrReplayDetected   = errors.New("ERR_REPLAY: OTP counter already consumed")
)

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var crockfordDecodeTable = func() [128]int {
	var t [128]int
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(crockfordAlphabet); i++ {
		t[crockfordAlphabet[i]] = i
	}
	return t
}()

type Key struct {
	Version      byte
	IssuerTag    [5]byte
	MasterSecret [20]byte
	Checksum     [4]byte
	KeyID        string
	Fingerprint  string
}

func (k Key) String() string {
	return fmt.Sprintf("KotpKey(v=%d, keyId=%s, fp=%s)", k.Version, k.KeyID, k.Fingerprint)
}

func (k Key) EncodedString() string {
	var raw [PayloadBytes]byte
	raw[0] = k.Version
	copy(raw[1:6], k.IssuerTag[:])
	copy(raw[6:26], k.MasterSecret[:])
	copy(raw[26:30], k.Checksum[:])
	return EncodeCrockfordGrouped(raw[:])
}

func (k Key) PairingURI(label string) string {
	clean := strings.TrimSpace(label)
	if len([]rune(clean)) > 64 {
		clean = string([]rune(clean)[:64])
	}
	if clean == "" {
		return "kotp://v1?k=" + k.EncodedString()
	}
	return "kotp://v1?k=" + k.EncodedString() + "&label=" + strings.ReplaceAll(url.QueryEscape(clean), "+", "%20")
}

func EncodeCrockfordGrouped(data []byte) string {
	var sb strings.Builder
	var buf uint32
	bits := 0
	count := 0
	for _, b := range data {
		buf = (buf << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			if count > 0 && count%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(crockfordAlphabet[(buf>>bits)&0x1F])
			count++
		}
	}
	return sb.String()
}

func DecodeCrockfordStrict(input string, expectedBytes int) ([]byte, error) {
	expectedChars := (expectedBytes * 8) / 5
	norm := make([]byte, 0, expectedChars)
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-' || ch == '_' {
			continue
		}
		if ch >= 128 {
			return nil, ErrInvalidChar
		}
		if ch >= 'a' && ch <= 'z' {
			ch -= 32
		}
		switch ch {
		case 'O':
			ch = '0'
		case 'I', 'L':
			ch = '1'
		}
		if crockfordDecodeTable[ch] < 0 {
			return nil, ErrInvalidChar
		}
		norm = append(norm, ch)
	}
	if len(norm) != expectedChars {
		return nil, ErrInvalidLength
	}
	out := make([]byte, expectedBytes)
	var buf uint32
	bits := 0
	pos := 0
	for _, ch := range norm {
		buf = (buf << 5) | uint32(crockfordDecodeTable[ch])
		bits += 5
		if bits >= 8 {
			bits -= 8
			out[pos] = byte((buf >> bits) & 0xFF)
			pos++
		}
	}
	return out, nil
}

func computeChecksum(body []byte) [4]byte {
	h := sha256.New()
	h.Write(keyChkPrefix)
	h.Write(body)
	sum := h.Sum(nil)
	var out [4]byte
	copy(out[:], sum[:4])
	return out
}

func computeIdentity(body []byte) (string, string) {
	h := sha256.New()
	h.Write(keyFpPrefix)
	h.Write(body)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16]), EncodeCrockfordGrouped(sum[:5])
}

func GenerateV1Key() (Key, error) {
	var body [BodyBytes]byte
	body[0] = ProtocolVersionV1
	if _, err := rand.Read(body[1:]); err != nil {
		return Key{}, err
	}
	chk := computeChecksum(body[:])
	keyID, fp := computeIdentity(body[:])
	var k Key
	k.Version = ProtocolVersionV1
	copy(k.IssuerTag[:], body[1:6])
	copy(k.MasterSecret[:], body[6:26])
	k.Checksum = chk
	k.KeyID = keyID
	k.Fingerprint = fp
	return k, nil
}

func ParseKey(encoded string, allowAnyVersion bool) (Key, error) {
	raw, err := DecodeCrockfordStrict(encoded, PayloadBytes)
	if err != nil {
		return Key{}, err
	}
	body := raw[:BodyBytes]
	expectedChk := computeChecksum(body)
	if subtle.ConstantTimeCompare(raw[BodyBytes:], expectedChk[:]) != 1 {
		return Key{}, ErrChecksumMismatch
	}
	if !allowAnyVersion && raw[0] != ProtocolVersionV1 {
		return Key{}, ErrUnsupportedVer
	}
	keyID, fp := computeIdentity(body)
	var k Key
	k.Version = raw[0]
	copy(k.IssuerTag[:], raw[1:6])
	copy(k.MasterSecret[:], raw[6:26])
	copy(k.Checksum[:], raw[26:30])
	k.KeyID = keyID
	k.Fingerprint = fp
	return k, nil
}

func hmacSHA256(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func GenerateForCounter(k Key, counter int64) (string, error) {
	if counter < 0 {
		return "", ErrInvalidTimestamp
	}
	ver := []byte{k.Version}
	prk := hmacSHA256(hkdfSalt, k.MasterSecret[:])
	subkey := hmacSHA256(prk, hkdfPrefix, ver, k.IssuerTag[:], []byte{0x01})

	var counterBe [8]byte
	binary.BigEndian.PutUint64(counterBe[:], uint64(counter))

	macOut := hmacSHA256(subkey, macPrefix, ver, k.IssuerTag[:], counterBe[:])
	h := sha256.New()
	h.Write(mixPrefix)
	h.Write(macOut)
	h.Write(counterBe[:])
	digest := h.Sum(nil)

	off := int(digest[31] & 0x0F)
	bin := (uint32(digest[off]&0x7F) << 24) |
		(uint32(digest[off+1]) << 16) |
		(uint32(digest[off+2]) << 8) |
		uint32(digest[off+3])
	return fmt.Sprintf("%06d", bin%Modulus), nil
}

func GenerateOTP(k Key, utcUnixSec int64) (string, int64, error) {
	if utcUnixSec < 0 {
		return "", 0, ErrInvalidTimestamp
	}
	counter := utcUnixSec / StepSeconds
	code, err := GenerateForCounter(k, counter)
	return code, counter, err
}

// VerifyWindow evaluates [-1, 0, +1] steps in constant time without early exit.
func VerifyWindow(k Key, candidateCode string, utcUnixSec int64) (matched bool, matchedCounter int64, offsetSteps int, err error) {
	if utcUnixSec < 0 {
		return false, 0, 0, ErrInvalidTimestamp
	}
	cleaned := strings.ReplaceAll(strings.TrimSpace(candidateCode), " ", "")
	if len(cleaned) != Digits {
		return false, 0, 0, ErrInvalidOtpFormat
	}
	for i := 0; i < Digits; i++ {
		if cleaned[i] < '0' || cleaned[i] > '9' {
			return false, 0, 0, ErrInvalidOtpFormat
		}
	}
	currentCounter := utcUnixSec / StepSeconds
	candBytes := []byte(cleaned)
	for _, delta := range []int{-1, 0, 1} {
		target := currentCounter + int64(delta)
		if target < 0 {
			continue
		}
		expected, gerr := GenerateForCounter(k, target)
		if gerr != nil {
			return false, 0, 0, gerr
		}
		eq := subtle.ConstantTimeCompare([]byte(expected), candBytes) == 1
		if eq && !matched {
			matched = true
			matchedCounter = target
			offsetSteps = delta
		}
	}
	return matched, matchedCounter, offsetSteps, nil
}
