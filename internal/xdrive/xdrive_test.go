package xdrive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testSpec() *Spec {
	return &Spec{Name: "xdrive-main", Role: RoleExit, FolderID: "folder1234"}
}

func testSecret() *Secret {
	return &Secret{
		UUID:         "b831381d-6324-4d53-ad4f-8cda48b30811",
		Encryption:   "mlkem768x25519plus.native.600s.encvalue",
		Decryption:   "mlkem768x25519plus.native.600s.decvalue",
		ClientID:     "cid.apps.googleusercontent.com",
		ClientSecret: "GOCSPX-test-secret",
		RefreshToken: "1//test-refresh-token",
	}
}

func TestXdriveDefaultsAndValidate(t *testing.T) {
	spec := testSpec()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if spec.EagerWindowMs != 10000 || spec.ALPN != "h2" ||
		spec.Address != "www.google.com" || spec.ServerName != "www.google.com" ||
		spec.ExitPort != 10000 || spec.TargetHost != "127.0.0.1" || spec.TargetPort != 2095 {
		t.Fatalf("defaults wrong: %+v", spec)
	}
	// forwardListen 0 stays off (pairing/form default it to 2100).
	if spec.ForwardListen != 0 {
		t.Fatalf("forwardListen defaulted to %d, want 0=off preserved", spec.ForwardListen)
	}
	if spec.ExitInboundTag() != "xdrive-xdrive-main-exit" ||
		spec.ForwardInboundTag() != "xdrive-xdrive-main-fwd" ||
		spec.OutboundTag() != "xdrive-xdrive-main-out" ||
		spec.ClientEmail() != "xdrive-xdrive-main@xdrive.local" {
		t.Fatal("tags wrong")
	}
	for _, bad := range []*Spec{
		{Name: "Bad_Name", Role: RoleExit, FolderID: "f"},
		{Name: "ok", Role: "middle", FolderID: "f"},
		{Name: "ok", Role: RoleExit},
		{Name: "ok", Role: RoleExit, FolderID: "f", ALPN: "h1"},
		{Name: "ok", Role: RoleExit, FolderID: "f", ExitPort: 70000},
		{Name: "ok", Role: RoleEntry, FolderID: "f", ForwardListen: -1},
		{Name: "ok", Role: RoleExit, FolderID: "f", EagerWindowMs: -5},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("spec %+v should not validate", bad)
		}
	}
}

func TestXdriveSecretValidate(t *testing.T) {
	if err := testSecret().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Secret){
		func(s *Secret) { s.UUID = "nope" },
		func(s *Secret) { s.Encryption = "none" },
		func(s *Secret) { s.Decryption = "" },
		func(s *Secret) { s.ClientSecret = "" },
		func(s *Secret) { s.RefreshToken = " " },
	} {
		sec := testSecret()
		mutate(sec)
		if err := sec.Validate(); err == nil {
			t.Fatalf("secret %+v should not validate", sec)
		}
	}
}

func decodeMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestXdriveExitConfigShape(t *testing.T) {
	spec, sec := testSpec(), testSecret()
	spec.Xmux = map[string]any{"maxConcurrency": 4}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	settings := decodeMap(t, spec.ExitInboundSettings(sec))
	if settings["decryption"] != sec.Decryption {
		t.Fatalf("decryption = %v", settings["decryption"])
	}
	clients := settings["clients"].([]any)
	client := clients[0].(map[string]any)
	if client["id"] != sec.UUID || client["email"] != spec.ClientEmail() {
		t.Fatalf("client = %v", client)
	}
	if _, hasFlow := client["flow"]; hasFlow {
		t.Fatal("exit client must have no flow")
	}
	stream := decodeMap(t, spec.ExitStreamSettings(sec))
	if stream["network"] != "xdrive" {
		t.Fatalf("network = %v", stream["network"])
	}
	if _, hasSecurity := stream["security"]; hasSecurity {
		t.Fatal("exit stream must have no security key (guide/fixture)")
	}
	xd := stream["xdriveSettings"].(map[string]any)
	if xd["service"] != "google-drive" || xd["remoteFolder"] != "folder1234" ||
		xd["eagerWindowMs"] != float64(10000) {
		t.Fatalf("xdriveSettings = %v", xd)
	}
	secrets := xd["secrets"].([]any)
	if len(secrets) != 3 || secrets[0] != sec.ClientID ||
		secrets[1] != sec.ClientSecret || secrets[2] != sec.RefreshToken {
		t.Fatalf("secrets order = %v", secrets)
	}
	if _, hasXmux := xd["xmux"]; hasXmux {
		t.Fatal("xmux is client-only, must not be on exit inbound")
	}
	rule := spec.ExitRoutingRule()
	if rule["outboundTag"] != "direct" ||
		rule["inboundTag"].([]string)[0] != spec.ExitInboundTag() {
		t.Fatalf("exit rule = %v", rule)
	}
}

func TestXdriveEntryOutboundShape(t *testing.T) {
	spec, sec := testSpec(), testSecret()
	spec.Role = RoleEntry
	spec.ALPN = "h3"
	spec.Xmux = map[string]any{"maxConcurrency": 4}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	ob := spec.EntryOutboundJSON(sec)
	if ob["tag"] != spec.OutboundTag() || ob["protocol"] != "vless" {
		t.Fatalf("outbound = %v", ob)
	}
	settings := ob["settings"].(map[string]any)
	if settings["address"] != "www.google.com" || settings["port"] != 443 ||
		settings["id"] != sec.UUID || settings["encryption"] != sec.Encryption {
		t.Fatalf("settings = %v", settings)
	}
	if _, hasFlow := settings["flow"]; hasFlow {
		t.Fatal("entry outbound must have no flow")
	}
	stream := ob["streamSettings"].(map[string]any)
	if stream["network"] != "xdrive" || stream["security"] != "tls" {
		t.Fatalf("stream = %v", stream)
	}
	tls := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "www.google.com" || tls["fingerprint"] != "chrome" ||
		tls["alpn"].([]string)[0] != "h3" {
		t.Fatalf("tls = %v", tls)
	}
	xd := stream["xdriveSettings"].(map[string]any)
	if xd["xmux"] == nil {
		t.Fatal("xmux must be emitted on entry when set")
	}
	mux := ob["mux"].(map[string]any)
	if mux["enabled"] != true || mux["concurrency"].(int) < 128 {
		t.Fatalf("mux = %v, want enabled concurrency>=128", mux)
	}
	// No xmux when unset.
	spec.Xmux = nil
	xd = spec.EntryOutboundJSON(sec)["streamSettings"].(map[string]any)["xdriveSettings"].(map[string]any)
	if _, has := xd["xmux"]; has {
		t.Fatal("xmux must be omitted when empty")
	}
	rule := spec.EntryRoutingRule()
	if rule["outboundTag"] != spec.OutboundTag() ||
		rule["inboundTag"].([]string)[0] != spec.ForwardInboundTag() {
		t.Fatalf("entry rule = %v", rule)
	}
	fwd := decodeMap(t, spec.ForwardInboundSettings())
	if fwd["rewriteAddress"] != "127.0.0.1" || fwd["rewritePort"] != float64(2095) ||
		fwd["allowedNetwork"] != "tcp" || fwd["followRedirect"] != false {
		t.Fatalf("forward settings = %v", fwd)
	}
}

func TestXdriveClientConfigShape(t *testing.T) {
	spec, sec := testSpec(), testSecret()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := spec.ClientConfigJSON(sec, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := decodeMap(t, raw)
	if cfg["version"].(map[string]any)["min"] != "26.11.8" {
		t.Fatalf("version = %v", cfg["version"])
	}
	if cfg["log"].(map[string]any)["loglevel"] != "warning" {
		t.Fatalf("log = %v", cfg["log"])
	}
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	if in["listen"] != "127.0.0.1" || in["port"] != float64(10808) ||
		in["protocol"] != "socks" || in["settings"].(map[string]any)["udp"] != true {
		t.Fatalf("socks inbound = %v", in)
	}
	out := cfg["outbounds"].([]any)[0].(map[string]any)
	if out["tag"] != "xdrive" || out["protocol"] != "vless" {
		t.Fatalf("outbound = %v", out)
	}
	if out["mux"].(map[string]any)["concurrency"].(float64) < 128 {
		t.Fatalf("mux = %v", out["mux"])
	}
}

func TestXdrivePairingRoundtrip(t *testing.T) {
	spec, sec := testSpec(), testSecret()
	spec.ExitInboundID = 42
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	code, err := EncodePairing(spec, sec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "xuixdrv1-") {
		t.Fatalf("code = %s", code)
	}
	gotSpec, gotSec, err := DecodePairing(code, "")
	if err != nil {
		t.Fatal(err)
	}
	if gotSpec.Role != RoleEntry {
		t.Fatalf("role = %s, want entry flip", gotSpec.Role)
	}
	if gotSpec.ExitInboundID != 0 || gotSpec.ForwardInboundID != 0 {
		t.Fatal("provisioned IDs must be cleared")
	}
	if gotSpec.ForwardListen != DefaultForwardListen {
		t.Fatalf("forwardListen = %d, want pairing default %d", gotSpec.ForwardListen, DefaultForwardListen)
	}
	if *gotSec != *sec {
		t.Fatalf("secret mismatch: %+v", gotSec)
	}
	renamed, _, err := DecodePairing(code, "other-name")
	if err != nil || renamed.Name != "other-name" {
		t.Fatalf("rename: %v %+v", err, renamed)
	}
	// Tamper: flip a payload character.
	tampered := []byte(code)
	i := len(tampered) - 5
	if tampered[i] == 'A' {
		tampered[i] = 'B'
	} else {
		tampered[i] = 'A'
	}
	if _, _, err := DecodePairing(string(tampered), ""); err == nil {
		t.Fatal("tampered code must fail")
	}
	if _, _, err := DecodePairing("xuivrev1-abc", ""); err == nil {
		t.Fatal("wrong prefix must fail")
	}
	entry := testSpec()
	entry.Role = RoleEntry
	if _, err := EncodePairing(entry, sec); err == nil {
		t.Fatal("entry must not generate pairing code")
	}
}

func fakeGoogle(t *testing.T, tokenStatus int, tokenBody, driveBody string, driveStatus int) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil ||
			r.Form.Get("grant_type") != "refresh_token" ||
			r.Form.Get("client_id") == "" || r.Form.Get("client_secret") == "" ||
			r.Form.Get("refresh_token") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(tokenStatus)
		_, _ = w.Write([]byte(tokenBody))
	})
	mux.HandleFunc("/drive/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(driveStatus)
		_, _ = w.Write([]byte(driveBody))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	oldToken, oldDrive := GoogleTokenURL, GoogleDriveBaseURL
	GoogleTokenURL = srv.URL + "/token"
	GoogleDriveBaseURL = srv.URL + "/drive/v3"
	t.Cleanup(func() { GoogleTokenURL, GoogleDriveBaseURL = oldToken, oldDrive })
}

func TestXdriveTestCredentialsSuccess(t *testing.T) {
	fakeGoogle(t, 200, `{"access_token":"test-access-token"}`,
		`{"id":"folder1234","name":"xray-tunnel","mimeType":"application/vnd.google-apps.folder"}`, 200)
	name, err := TestCredentials(context.Background(), "cid", "csecret", "rtoken", "folder1234")
	if err != nil {
		t.Fatal(err)
	}
	if name != "xray-tunnel" {
		t.Fatalf("folder name = %q", name)
	}
}

func TestXdriveTestCredentialsInvalidGrantRedacted(t *testing.T) {
	fakeGoogle(t, 400,
		`{"error":"invalid_grant","error_description":"Token has been expired or revoked. csecret rtoken"}`,
		`{}`, 200)
	_, err := TestCredentials(context.Background(), "cid", "csecret-value", "rtoken-value", "folder1234")
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("err = %v, want invalid_grant", err)
	}
	for _, leak := range []string{"csecret-value", "rtoken-value", "expired or revoked"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error leaks %q: %v", leak, err)
		}
	}
}

func TestXdriveTestCredentialsNotFolder(t *testing.T) {
	fakeGoogle(t, 200, `{"access_token":"test-access-token"}`,
		`{"id":"file1","name":"notes.txt","mimeType":"text/plain"}`, 200)
	_, err := TestCredentials(context.Background(), "cid", "csecret", "rtoken", "file1")
	if err == nil || !strings.Contains(err.Error(), "not a Google Drive folder") {
		t.Fatalf("err = %v", err)
	}
}

func TestXdriveTestCredentialsDriveErrorRedacted(t *testing.T) {
	fakeGoogle(t, 200, `{"access_token":"test-access-token"}`,
		`{"error":{"code":404,"message":"File not found: folder1234 csecret","status":"NOT_FOUND"}}`, 404)
	_, err := TestCredentials(context.Background(), "cid", "csecret-value", "rtoken", "folder1234")
	if err == nil || !strings.Contains(err.Error(), "NOT_FOUND") {
		t.Fatalf("err = %v, want NOT_FOUND", err)
	}
	if strings.Contains(err.Error(), "csecret-value") || strings.Contains(err.Error(), "File not found") {
		t.Fatalf("error leaks body: %v", err)
	}
}
