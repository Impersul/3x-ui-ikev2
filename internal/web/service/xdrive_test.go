package service

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/xdrive"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestXdriveXrayOK(t *testing.T) {
	for _, tc := range []struct {
		version string
		ok      bool
	}{
		{"26.11.8", true},
		{"26.11.9", true},
		{"27.1.1", true},
		{"v26.12.0", true},
		{"26.11.7", false},
		{"26.10.17", false},
		{"", false},
		{"Unknown", false},
		{"garbage", false},
	} {
		ok, detail := xdriveXrayOK(tc.version)
		if ok != tc.ok {
			t.Errorf("xdriveXrayOK(%q) = %v (%s), want %v", tc.version, ok, detail, tc.ok)
		}
		if detail == "" {
			t.Errorf("xdriveXrayOK(%q) detail empty", tc.version)
		}
	}
}

func TestXdriveMergeSecret(t *testing.T) {
	stored := &xdrive.Secret{
		UUID:       "b831381d-6324-4d53-ad4f-8cda48b30811",
		Encryption: "enc", Decryption: "dec",
		ClientID: "cid", ClientSecret: "csecret", RefreshToken: "rtoken",
	}
	if got := mergeXdriveSecret(stored, nil); got != stored {
		t.Fatal("nil next must keep stored")
	}
	merged := mergeXdriveSecret(stored, &xdrive.Secret{ClientSecret: "new-secret"})
	if merged.ClientSecret != "new-secret" || merged.ClientID != "cid" ||
		merged.RefreshToken != "rtoken" || merged.UUID != stored.UUID ||
		merged.Encryption != "enc" || merged.Decryption != "dec" {
		t.Fatalf("merged = %+v", merged)
	}
}

func TestXdriveSecretEncryptionRoundtrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	sec := &xdrive.Secret{
		UUID:       "b831381d-6324-4d53-ad4f-8cda48b30811",
		Encryption: "enc-value", Decryption: "dec-value",
		ClientID: "cid", ClientSecret: "csecret-value", RefreshToken: "rtoken-value",
	}
	blob, err := encryptXdriveSecret(key, sec)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"csecret-value", "rtoken-value", "enc-value", sec.UUID} {
		if strings.Contains(blob, leak) {
			t.Fatalf("blob leaks %q", leak)
		}
	}
	got, err := decryptXdriveSecret(key, blob)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *sec {
		t.Fatalf("roundtrip = %+v", got)
	}
	if _, err := decryptXdriveSecret(bytes.Repeat([]byte{9}, 32), blob); err == nil {
		t.Fatal("wrong key must fail")
	}
}

func TestXdrivePickVlessEncAuth(t *testing.T) {
	auths := []map[string]string{
		{"id": "x25519", "encryption": "enc-x", "decryption": "dec-x"},
		{"id": "mlkem768", "encryption": "enc-m", "decryption": "dec-m"},
	}
	enc, dec, ok := pickVlessEncAuth(auths)
	if !ok || enc != "enc-m" || dec != "dec-m" {
		t.Fatalf("pick = %q %q %v, want mlkem768", enc, dec, ok)
	}
	enc, dec, ok = pickVlessEncAuth(auths[:1])
	if !ok || enc != "enc-x" || dec != "dec-x" {
		t.Fatalf("fallback pick = %q %q %v", enc, dec, ok)
	}
	if _, _, ok := pickVlessEncAuth(nil); ok {
		t.Fatal("empty auths must not be ok")
	}
	if _, _, ok := pickVlessEncAuth([]map[string]string{{"id": "mlkem768"}}); ok {
		t.Fatal("incomplete auth must not be ok")
	}
}

func TestXdriveMaskFolderID(t *testing.T) {
	if got := maskFolderID("folder1234"); got != "…1234" {
		t.Fatalf("mask = %q", got)
	}
	if got := maskFolderID("ab"); got != "…" {
		t.Fatalf("short mask = %q", got)
	}
}

// The entry outbound must pass the vendored core loader that
// SaveXraySetting runs (encryption + mux + xdrive + TLS ALPN).
func TestXdriveEntryOutboundAcceptedByCoreLoader(t *testing.T) {
	spec := &xdrive.Spec{Name: "xdrive-main", Role: xdrive.RoleEntry, FolderID: "folder1234"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	sec := &xdrive.Secret{
		UUID:         "b831381d-6324-4d53-ad4f-8cda48b30811",
		Encryption:   "mlkem768x25519plus.native.0rtt.hT4AY_tPWY9NVuKR3BIXxXq6zx9DqN2X86QPYW09XEM",
		Decryption:   "mlkem768x25519plus.native.600s.mMFxPe7lz5xoq2qBk22cQYefu5fpc_2dGR8lMOKem0E",
		ClientID:     "cid",
		ClientSecret: "csecret",
		RefreshToken: "rtoken",
	}
	for _, alpn := range []string{"h2", "h3"} {
		spec.ALPN = alpn
		raw, _ := json.Marshal(spec.EntryOutboundJSON(sec))
		if err := xray.ValidateOutboundConfig(raw); err != nil {
			t.Errorf("alpn %s outbound rejected by core loader: %v", alpn, err)
		}
	}
}
