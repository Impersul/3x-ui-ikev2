package strongswan

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testSettings() Settings {
	return Settings{ServerAddress: "vpn.example.com"}
}

func TestRenderSwanctl(t *testing.T) {
	conf, err := RenderSwanctl(testSettings(), []Client{
		{Username: "user1", Password: `pa"ss\word1`},
	}, CertFiles{ServerCert: "srv.pem", ServerKey: "srv-key.pem", CACert: "ca.pem"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"version = 2",
		"local_addrs = %any",
		"aes256-sha256-modp2048",
		"auth = eap-mschapv2",
		"id = vpn.example.com",
		"certs = srv.pem",
		"local_ts = 0.0.0.0/0",
		"addrs = 10.10.10.0/24",
		"dns = 1.1.1.1, 8.8.8.8",
		"eap-user1 {",
		`secret = "pa\"ss\\word1"`,
		"unique = never",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q\n%s", want, conf)
		}
	}
}

func TestRenderRejectsBadInput(t *testing.T) {
	certs := CertFiles{ServerCert: "srv.pem"}
	if _, err := RenderSwanctl(Settings{}, nil, certs); err == nil {
		t.Error("empty server address accepted")
	}
	bad := testSettings()
	bad.PoolCIDR = "10.0.0.0/8"
	if _, err := RenderSwanctl(bad, nil, certs); err == nil {
		t.Error("oversized pool accepted")
	}
	if _, err := RenderSwanctl(testSettings(), []Client{
		{Username: "a b", Password: "longenough"},
	}, certs); err == nil {
		t.Error("username with space accepted")
	}
	if _, err := RenderSwanctl(testSettings(), []Client{
		{Username: "dup", Password: "longenough"},
		{Username: "dup", Password: "longenough"},
	}, certs); err == nil {
		t.Error("duplicate username accepted")
	}
}

func TestEnsureCertsAndMobileConfig(t *testing.T) {
	dir := t.TempDir()
	paths := CertPaths{
		CACert:     filepath.Join(dir, "ca.pem"),
		CAKey:      filepath.Join(dir, "ca-key.pem"),
		ServerCert: filepath.Join(dir, "srv.pem"),
		ServerKey:  filepath.Join(dir, "srv-key.pem"),
	}
	caPEM, err := EnsureCerts(paths, "vpn.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	// Second call must reuse, not rotate, the CA.
	again, err := EnsureCerts(paths, "vpn.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(caPEM) {
		t.Error("CA rotated on second EnsureCerts")
	}
	srv, err := readCert(paths.ServerCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.VerifyHostname("vpn.example.com"); err != nil {
		t.Errorf("server cert SAN wrong: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA PEM does not parse")
	}
	if _, err := srv.Verify(x509.VerifyOptions{DNSName: "vpn.example.com", Roots: pool}); err != nil {
		t.Errorf("server cert does not chain to CA: %v", err)
	}
	if info, err := os.Stat(paths.CAKey); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("CA key perms = %v, %v; want 0600", info.Mode().Perm(), err)
	}

	profile, err := MobileConfig("user1", testSettings(),
		Client{Username: "user1", Password: "p<ss&word1"}, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	text := string(profile)
	for _, want := range []string{
		"<string>IKEv2</string>",
		"<string>vpn.example.com</string>",
		"<string>p&lt;ss&amp;word1</string>",
		"<key>ExtendedAuthEnabled</key>",
		"<key>IncludeAllNetworks</key>",
		"com.apple.security.root",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("mobileconfig missing %q", want)
		}
	}
	if block, _ := pem.Decode(caPEM); block == nil {
		t.Fatal("CA PEM decode failed")
	}
}

const sampleSAs = `ikev2: #7, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'vpn.example.com' @ 203.0.113.5[500]
  remote 'user1' @ 198.51.100.9[4500] EAP: 'user1' [MSCHAPV2]
  AES_GCM_16-256/PRF_HMAC_SHA2_256/CURVE_25519
  established 360s ago, rekeying in 12000s
  net: #9, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP SPIs: cccc_i dddd_r
    AES_GCM_16-256, 1048576 bytes_i (900 pkts, 2s ago), 2097152 bytes_o (1100 pkts, 2s ago), rekeying in 3000s
    local  0.0.0.0/0
    remote 10.10.10.2/32
ikev2: #8, CONNECTING, IKEv2, eeee_i* 0000_r
  remote '%any' @ 198.51.100.10[500]
`

func TestParseSessions(t *testing.T) {
	sessions := ParseSessions(sampleSAs)
	if len(sessions) != 1 {
		t.Fatalf("got %d sessions, want 1: %+v", len(sessions), sessions)
	}
	s := sessions[0]
	if s.IKEID != 7 || s.Username != "user1" || s.RemoteIP != "198.51.100.9" ||
		s.BytesIn != 1048576 || s.BytesOut != 2097152 {
		t.Errorf("session parsed wrong: %+v", s)
	}
}

func TestManagerApplyAndStatus(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "swanctl" && args[0] == "--version":
			return "strongSwan swanctl 5.9.13\n", nil
		case name == "swanctl" && args[0] == "--list-sas":
			return sampleSAs, nil
		case name == "systemctl" && args[0] == "cat":
			if args[1] == "strongswan" {
				return "[Unit]\n", nil
			}
			return "", os.ErrNotExist
		case name == "systemctl" && args[0] == "is-active":
			return "active\n", nil
		}
		return "", nil
	}
	m := &Manager{SwanctlDir: t.TempDir(), DataDir: t.TempDir(), Run: run}
	err := m.Apply(context.Background(), testSettings(),
		[]Client{{Username: "user1", Password: "longenough1"}})
	if err != nil {
		t.Fatal(err)
	}
	confPath := filepath.Join(m.SwanctlDir, "conf.d", "x-ui-ikev2.conf")
	info, err := os.Stat(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("conf perms = %v, want 0600 (holds secrets)", info.Mode().Perm())
	}
	st := m.Status(context.Background())
	if !st.Installed || st.Version != "5.9.13" || !st.ServiceActive || st.Sessions != 1 {
		t.Errorf("status wrong: %+v", st)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "swanctl --load-all") {
		t.Errorf("Apply did not reload:\n%s", joined)
	}
}
