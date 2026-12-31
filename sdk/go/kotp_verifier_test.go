package kotp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testVectorDoc struct {
	Keys map[string]struct {
		Encoded     string `json:"encoded"`
		KeyID       string `json:"keyId"`
		Fingerprint string `json:"fingerprint"`
	} `json:"keys"`
	PositiveVectors []struct {
		ID              string `json:"id"`
		KeyRef          string `json:"keyRef"`
		AllowAnyVersion bool   `json:"allowAnyVersion"`
		UnixSec         int64  `json:"unixSec"`
		ExpectedOTP     string `json:"expectedOtp"`
		Rfc6238Sha1     string `json:"rfc6238Sha1"`
		Rfc6238Sha256   string `json:"rfc6238Sha256"`
	} `json:"positiveVectors"`
	WindowVerificationChecks struct {
		KeyRef      string `json:"keyRef"`
		BaseUnixSec int64  `json:"baseUnixSec"`
		Accepts     []struct {
			Code           string `json:"code"`
			ExpectedOffset int    `json:"expectedOffset"`
		} `json:"accepts"`
		Rejects []struct {
			UnixSecOfCode int64 `json:"unixSecOfCode"`
		} `json:"rejects"`
	} `json:"windowVerificationChecks"`
	NegativeVectors []struct {
		ID            string `json:"id"`
		Kind          string `json:"kind"`
		Input         string `json:"input"`
		KeyRef        string `json:"keyRef"`
		UnixSec       int64  `json:"unixSec"`
		ExpectedError string `json:"expectedError"`
	} `json:"negativeVectors"`
}

func TestOfficialVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "kotp-test-vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc testVectorDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}

	for _, vec := range doc.PositiveVectors {
		kcfg := doc.Keys[vec.KeyRef]
		k, err := ParseKey(kcfg.Encoded, vec.AllowAnyVersion)
		if err != nil {
			t.Fatalf("%s parse key: %v", vec.ID, err)
		}
		if k.Fingerprint != kcfg.Fingerprint {
			t.Fatalf("%s fp=%s want=%s", vec.ID, k.Fingerprint, kcfg.Fingerprint)
		}
		if kcfg.KeyID != "" && k.KeyID != kcfg.KeyID {
			t.Fatalf("%s keyId=%s want=%s", vec.ID, k.KeyID, kcfg.KeyID)
		}
		got, _, err := GenerateOTP(k, vec.UnixSec)
		if err != nil {
			t.Fatalf("%s generate: %v", vec.ID, err)
		}
		if got != vec.ExpectedOTP {
			t.Fatalf("%s otp=%s want=%s", vec.ID, got, vec.ExpectedOTP)
		}
		if got == vec.Rfc6238Sha1 || got == vec.Rfc6238Sha256 {
			t.Fatalf("%s collided with RFC 6238", vec.ID)
		}
	}

	wc := doc.WindowVerificationChecks
	wkey, err := ParseKey(doc.Keys[wc.KeyRef].Encoded, false)
	if err != nil {
		t.Fatalf("window key: %v", err)
	}
	for _, acc := range wc.Accepts {
		ok, _, off, err := VerifyWindow(wkey, acc.Code, wc.BaseUnixSec)
		if err != nil || !ok || off != acc.ExpectedOffset {
			t.Fatalf("window accept failed: code=%s ok=%v off=%d err=%v", acc.Code, ok, off, err)
		}
	}
	for _, rej := range wc.Rejects {
		code, _, err := GenerateOTP(wkey, rej.UnixSecOfCode)
		if err != nil {
			t.Fatalf("window reject gen: %v", err)
		}
		ok, _, _, err := VerifyWindow(wkey, code, wc.BaseUnixSec)
		if err != nil || ok {
			t.Fatalf("window reject should fail: ts=%d ok=%v err=%v", rej.UnixSecOfCode, ok, err)
		}
	}

	for _, neg := range doc.NegativeVectors {
		var verr error
		if neg.Kind == "INVALID_TIMESTAMP" {
			k, _ := ParseKey(doc.Keys[neg.KeyRef].Encoded, false)
			_, _, verr = GenerateOTP(k, neg.UnixSec)
		} else {
			_, verr = ParseKey(neg.Input, false)
		}
		if verr == nil || !strings.HasPrefix(verr.Error(), neg.ExpectedError) {
			t.Fatalf("%s got err=%v want prefix %s", neg.ID, verr, neg.ExpectedError)
		}
	}
}
