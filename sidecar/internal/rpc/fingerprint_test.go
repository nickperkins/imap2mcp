package rpc

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Fixed vectors shared with test/unit/cred-fingerprint.test.ts: the Node and Go derivations must agree.
const (
	fpTestSecret = "0123456789abcdef0123456789abcdef"
	fpTestKey    = "96f403e543ed3d949cfa027f7d3bab9717786510e1e7a90dca40eaa7d0c8d710"
)

func TestFingerprintKeyMatchesNode(t *testing.T) {
	if got := hex.EncodeToString(fingerprintKey(fpTestSecret)); got != fpTestKey {
		t.Fatalf("fingerprintKey = %s, want %s", got, fpTestKey)
	}
}

func TestCredFingerprintMatchesNode(t *testing.T) {
	key := fingerprintKey(fpTestSecret)
	got := credFingerprint(key, "alice@example.test", "hunter2-Ünï")
	want := "user_fp=84e10d3349cc677d pass_fp=65c4af58c8114b22 user_trim=false pass_trim=false pass_ascii=false"
	if got != want {
		t.Fatalf("credFingerprint = %q, want %q", got, want)
	}
}

func TestCredFingerprintKeyedAndDistinct(t *testing.T) {
	key := fingerprintKey(fpTestSecret)
	other := fingerprintKey(fpTestSecret + "x")
	a := credFingerprint(key, "u", "hunter2")
	if a != credFingerprint(key, "u", "hunter2") {
		t.Fatal("same key and credentials must give the same fingerprint")
	}
	if a == credFingerprint(other, "u", "hunter2") {
		t.Fatal("a different key must give a different fingerprint")
	}
	if a == credFingerprint(key, "u", "hunter3") {
		t.Fatal("a different password must give a different fingerprint")
	}
	if strings.Contains(a, "pass_len") || strings.Contains(a, "pass_sha") || strings.Contains(a, "user_len") {
		t.Fatalf("fingerprint leaks length or old field names: %s", a)
	}
	// Identical user and password must not share a value.
	same := credFingerprint(key, "same", "same")
	f := strings.Fields(same)
	if strings.TrimPrefix(f[0], "user_fp=") == strings.TrimPrefix(f[1], "pass_fp=") {
		t.Fatalf("user and password fingerprints collide: %s", same)
	}
}
