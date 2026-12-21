package vlessreverse

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- cert helpers ----

func makeCert(t *testing.T, dnsNames []string, notBefore, notAfter time.Time, signer crypto.Signer) (certPEM, keyPEM []byte) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0], Organization: []string{"Test CA"}},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	der8, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der8})
	return certPEM, keyPEM
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestValidateCertKey(t *testing.T) {
	now := time.Now()
	cert, key := makeCert(t, []string{"example.com", "*.example.com"},
		now.Add(-time.Hour), now.Add(90*24*time.Hour), ecKey(t))
	info, err := ValidateCertKey(cert, key, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if info.Expiry == 0 || info.Issuer == "" {
		t.Fatalf("info %+v", info)
	}
	if _, err := ValidateCertKey(cert, key, "sub.example.com"); err != nil {
		t.Fatalf("wildcard should cover sub: %v", err)
	}
	if _, err := ValidateCertKey(cert, key, "other.example.org"); err == nil {
		t.Fatal("mismatched domain accepted")
	}
	if _, err := ValidateCertKey(cert, key, "deep.sub.example.com"); err == nil {
		t.Fatal("wildcard covering two labels accepted")
	}
	// Key mismatch.
	_, otherKey := makeCert(t, []string{"example.com"},
		now.Add(-time.Hour), now.Add(time.Hour), ecKey(t))
	if _, err := ValidateCertKey(cert, otherKey, "example.com"); err == nil {
		t.Fatal("mismatched key accepted")
	}
	// Expired.
	expCert, expKey := makeCert(t, []string{"example.com"},
		now.Add(-48*time.Hour), now.Add(-time.Hour), ecKey(t))
	if _, err := ValidateCertKey(expCert, expKey, "example.com"); err == nil {
		t.Fatal("expired cert accepted")
	}
	// RSA + Ed25519 keys.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert, rsaKeyPEM := makeCert(t, []string{"example.com"},
		now.Add(-time.Hour), now.Add(time.Hour), rsaKey)
	if _, err := ValidateCertKey(rsaCert, rsaKeyPEM, "example.com"); err != nil {
		t.Fatalf("rsa: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edCert, edKeyPEM := makeCert(t, []string{"example.com"},
		now.Add(-time.Hour), now.Add(time.Hour), edKey)
	if _, err := ValidateCertKey(edCert, edKeyPEM, "example.com"); err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	if _, err := ValidateCertKey([]byte("nope"), key, "example.com"); err == nil {
		t.Fatal("garbage cert accepted")
	}
}

func TestInstallCertPerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	certFile, keyFile, err := InstallCert(dir, []byte("CERT"), []byte("KEY"))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{certFile: 0o644, keyFile: 0o600, dir: 0o700} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Fatalf("%s perm %o want %o", path, st.Mode().Perm(), want)
		}
	}
}

func TestTransferBundle(t *testing.T) {
	now := time.Now()
	cert, key := makeCert(t, []string{"example.com"},
		now.Add(-time.Hour), now.Add(90*24*time.Hour), ecKey(t))
	code, expiresAt, err := EncodeTransfer("example.com", cert, key, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, TransferPrefix) {
		t.Fatalf("prefix missing: %s", code[:20])
	}
	if expiresAt <= now.Unix() || expiresAt > now.Add(25*time.Hour).Unix() {
		t.Fatalf("expiresAt %d", expiresAt)
	}
	payload, err := DecodeTransfer(code, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if payload.Domain != "example.com" || payload.Cert != string(cert) || payload.Key != string(key) {
		t.Fatal("payload mismatch")
	}
	if _, err := DecodeTransfer(code, "wrong password"); err == nil {
		t.Fatal("wrong password accepted")
	} else if strings.Contains(err.Error(), "wrong password") && strings.Contains(err.Error(), code) {
		t.Fatal("error echoes code")
	}
	// Tamper: flip a character in the middle of the blob.
	b := []byte(code)
	mid := len(b) / 2
	if b[mid] == 'A' {
		b[mid] = 'B'
	} else {
		b[mid] = 'A'
	}
	if _, err := DecodeTransfer(string(b), "correct horse"); err == nil {
		t.Fatal("tampered code accepted")
	}
	// Expired.
	oldCode, _, err := encodeTransferAt("example.com", cert, key, "correct horse", now.Add(-25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTransferAt(oldCode, "correct horse", now); err == nil {
		t.Fatal("expired code accepted")
	}
	if _, _, err := EncodeTransfer("example.com", cert, key, "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err := DecodeTransfer("xuivrev1-abc", "correct horse"); err == nil {
		t.Fatal("wrong prefix accepted")
	}
}

func TestSecretEncryption(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vlessreverse-ssl.key")
	key, err := LoadOrCreateSSLKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(keyPath)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key perm %o", st.Mode().Perm())
	}
	key2, err := LoadOrCreateSSLKey(keyPath)
	if err != nil || string(key) != string(key2) {
		t.Fatal("key not stable")
	}
	enc, err := EncryptBlob(key, []byte("secret-token-value"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, "secret-token") {
		t.Fatal("blob leaks plaintext")
	}
	plain, err := DecryptBlob(key, enc)
	if err != nil || string(plain) != "secret-token-value" {
		t.Fatalf("roundtrip %q %v", plain, err)
	}
	if _, err := DecryptBlob(key, enc[:len(enc)-2]+"AA"); err == nil {
		t.Fatal("tampered blob accepted")
	}
	encFile := filepath.Join(dir, "sub", "token.enc")
	if err := WriteEncryptedFile(encFile, key, []byte("tok")); err != nil {
		t.Fatal(err)
	}
	st, _ = os.Stat(encFile)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("enc file perm %o", st.Mode().Perm())
	}
	plain, err = ReadEncryptedFile(encFile, key)
	if err != nil || string(plain) != "tok" {
		t.Fatalf("file roundtrip %q %v", plain, err)
	}
}

func TestZoneAndTXTNames(t *testing.T) {
	cases := map[string]string{
		"example.com":       "example.com",
		"sub.example.com":   "example.com",
		"a.b.example.com":   "example.com",
		"example.co.ir":     "example.co.ir",
		"sub.example.co.ir": "example.co.ir",
		"a.b.example.co.uk": "example.co.uk",
		"*.sub.example.com": "example.com",
	}
	for in, want := range cases {
		if got := RegistrableZone(in); got != want {
			t.Errorf("zone(%s)=%s want %s", in, got, want)
		}
	}
	if got := TXTRecordNameRelative("example.com", "example.com"); got != "_acme-challenge" {
		t.Errorf("apex txt %s", got)
	}
	if got := TXTRecordNameRelative("sub.example.com", "example.com"); got != "_acme-challenge.sub" {
		t.Errorf("sub txt %s", got)
	}
	if got := ChallengeTXTName("*.example.com"); got != "_acme-challenge.example.com" {
		t.Errorf("wildcard txt %s", got)
	}
}

func TestRenewalDue(t *testing.T) {
	now := time.Now()
	if !RenewalDue(now.Add(10*24*time.Hour).Unix(), now, 0) {
		t.Fatal("10d should be due")
	}
	if RenewalDue(now.Add(60*24*time.Hour).Unix(), now, 0) {
		t.Fatal("60d should not be due")
	}
	if RenewalDue(0, now, 0) {
		t.Fatal("unknown expiry should not be due")
	}
	if !RenewalDue(now.Add(-time.Hour).Unix(), now, 0) {
		t.Fatal("expired should be due")
	}
}

// ---- fake Arvan ----

type fakeArvan struct {
	mu      sync.Mutex
	creates []map[string]any
	deletes []string
	values  []string
	auth    string
	fail    bool
}

func (f *fakeArvan) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = r.Header.Get("Authorization")
		if f.fail {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"message":"invalid token"}`)
			return
		}
		switch r.Method {
		case http.MethodPost:
			var body map[string]any
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			f.creates = append(f.creates, body)
			if v, ok := body["value"].(map[string]any); ok {
				f.values = append(f.values, v["text"].(string))
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"data":{"id":%d}}`, 100+len(f.creates))
		case http.MethodDelete:
			f.deletes = append(f.deletes, r.URL.Path)
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"data":{}}`)
		}
	})
}

func TestArvanClient(t *testing.T) {
	fake := &fakeArvan{}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	client := &ArvanClient{BaseURL: srv.URL, Token: "test-token-123"}
	id, err := client.CreateTXT(context.Background(), "example.com", "_acme-challenge", "digest-value")
	if err != nil {
		t.Fatal(err)
	}
	if id != "101" {
		t.Fatalf("id %s", id)
	}
	if fake.auth != "test-token-123" {
		t.Fatalf("auth header %q", fake.auth)
	}
	body := fake.creates[0]
	if body["type"] != "txt" || body["name"] != "_acme-challenge" || body["ttl"] != float64(600) {
		t.Fatalf("payload %+v", body)
	}
	if v := body["value"].(map[string]any); v["text"] != "digest-value" {
		t.Fatalf("value %+v", v)
	}
	if body["upstream_https"] != "default" {
		t.Fatalf("upstream_https %+v", body)
	}
	if err := client.DeleteTXT(context.Background(), "example.com", id); err != nil {
		t.Fatal(err)
	}
	if len(fake.deletes) != 1 || !strings.HasSuffix(fake.deletes[0], "/dns-records/101") {
		t.Fatalf("deletes %v", fake.deletes)
	}
	// Error must not contain the token.
	fake.fail = true
	_, err = client.CreateTXT(context.Background(), "example.com", "_acme-challenge", "x")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "test-token-123") {
		t.Fatal("error leaks token")
	}
}

// ---- fake ACME ----

type fakeACME struct {
	mu          sync.Mutex
	base        string
	nonce       int
	identifiers []string
	authzValid  map[int]bool
	finalized   bool
	certPEM     []byte
	caKey       *ecdsa.PrivateKey
	caCert      *x509.Certificate
	caPEM       []byte
}

func newFakeACME(t *testing.T) (*fakeACME, *httptest.Server) {
	t.Helper()
	caKey := ecKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), IsCA: true,
		Subject:               pkix.Name{CommonName: "Fake LE CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	f := &fakeACME{
		authzValid: map[int]bool{},
		caKey:      caKey, caCert: caCert,
		caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	f.base = srv.URL
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeACME) writeJSON(w http.ResponseWriter, status int, v any) {
	f.nonce++
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", f.nonce))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// jwsPayload decodes the payload of a flattened JWS (no verification).
func jwsPayload(r *http.Request) map[string]any {
	raw, _ := io.ReadAll(r.Body)
	var jws struct {
		Payload string `json:"payload"`
	}
	_ = json.Unmarshal(raw, &jws)
	if jws.Payload == "" {
		return nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil
	}
	var payload map[string]any
	_ = json.Unmarshal(decoded, &payload)
	return payload
}

func (f *fakeACME) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/directory":
		f.writeJSON(w, 200, map[string]string{
			"newNonce":   f.base + "/acme/new-nonce",
			"newAccount": f.base + "/acme/new-account",
			"newOrder":   f.base + "/acme/new-order",
		})
	case r.URL.Path == "/acme/new-nonce":
		f.nonce++
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", f.nonce))
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/acme/new-account":
		_ = jwsPayload(r)
		w.Header().Set("Location", f.base+"/acme/acct/1")
		f.writeJSON(w, 201, map[string]any{"status": "valid"})
	case r.URL.Path == "/acme/new-order":
		payload := jwsPayload(r)
		f.identifiers = nil
		for _, id := range payload["identifiers"].([]any) {
			f.identifiers = append(f.identifiers, id.(map[string]any)["value"].(string))
		}
		var authzs []string
		for i := range f.identifiers {
			authzs = append(authzs, fmt.Sprintf("%s/acme/authz/%d", f.base, i))
		}
		w.Header().Set("Location", f.base+"/acme/order/1")
		f.writeJSON(w, 201, map[string]any{
			"status": "pending", "authorizations": authzs,
			"finalize": f.base + "/acme/finalize/1",
		})
	case strings.HasPrefix(r.URL.Path, "/acme/authz/"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/acme/authz/"), "%d", &idx)
		_ = jwsPayload(r)
		status := "pending"
		if f.authzValid[idx] {
			status = "valid"
		}
		ident := f.identifiers[idx]
		f.writeJSON(w, 200, map[string]any{
			"status":     status,
			"identifier": map[string]any{"type": "dns", "value": strings.TrimPrefix(ident, "*.")},
			"wildcard":   strings.HasPrefix(ident, "*."),
			"challenges": []map[string]any{{
				"type": "dns-01", "status": status,
				"url":   fmt.Sprintf("%s/acme/challenge/%d", f.base, idx),
				"token": fmt.Sprintf("token-%d", idx),
			}},
		})
	case strings.HasPrefix(r.URL.Path, "/acme/challenge/"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/acme/challenge/"), "%d", &idx)
		_ = jwsPayload(r)
		f.authzValid[idx] = true
		f.writeJSON(w, 200, map[string]any{"type": "dns-01", "status": "processing"})
	case r.URL.Path == "/acme/finalize/1":
		payload := jwsPayload(r)
		csrDER, err := base64.RawURLEncoding.DecodeString(payload["csr"].(string))
		if err != nil {
			f.writeJSON(w, 400, map[string]any{"type": "urn:ietf:params:acme:error:badCSR", "detail": "bad csr"})
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			f.writeJSON(w, 400, map[string]any{"type": "urn:ietf:params:acme:error:badCSR", "detail": "bad csr"})
			return
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: csr.DNSNames[0]},
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, f.caCert, csr.PublicKey, f.caKey)
		if err != nil {
			f.writeJSON(w, 500, map[string]any{"detail": "sign failed"})
			return
		}
		f.certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), f.caPEM...)
		f.finalized = true
		f.writeJSON(w, 200, map[string]any{"status": "processing"})
	case r.URL.Path == "/acme/order/1":
		_ = jwsPayload(r)
		var authzs []string
		for i := range f.identifiers {
			authzs = append(authzs, fmt.Sprintf("%s/acme/authz/%d", f.base, i))
		}
		order := map[string]any{
			"status": "pending", "authorizations": authzs,
			"finalize": f.base + "/acme/finalize/1",
		}
		if f.finalized {
			order["status"] = "valid"
			order["certificate"] = f.base + "/acme/cert/1"
		}
		f.writeJSON(w, 200, order)
	case r.URL.Path == "/acme/cert/1":
		_ = jwsPayload(r)
		f.nonce++
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", f.nonce))
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(f.certPEM)
	default:
		f.writeJSON(w, 404, map[string]any{"detail": "not found"})
	}
}

func TestAcmeManualFlowWildcard(t *testing.T) {
	_, srv := newFakeACME(t)
	client := &AcmeClient{
		DirectoryURL: srv.URL + "/directory",
		PollInterval: 10 * time.Millisecond,
		PollTimeout:  10 * time.Second,
	}
	pending, err := client.Start(context.Background(), "example.com", "admin@example.com", true, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending.TxtRecords) != 2 {
		t.Fatalf("txt records %+v", pending.TxtRecords)
	}
	for _, rec := range pending.TxtRecords {
		if rec.Name != "_acme-challenge.example.com" {
			t.Fatalf("txt name %s", rec.Name)
		}
	}
	if pending.TxtRecords[0].Value == pending.TxtRecords[1].Value {
		t.Fatal("apex/wildcard TXT values must differ")
	}
	// Independently recompute the digest for token-0.
	accountKey, err := parseECKeyPEM(pending.AccountKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pub := &accountKey.PublicKey
	rawPub, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(rawPub[1:33]),
		base64.RawURLEncoding.EncodeToString(rawPub[33:65]))
	thumb := sha256.Sum256([]byte(jwk))
	keyAuth := "token-0." + base64.RawURLEncoding.EncodeToString(thumb[:])
	digest := sha256.Sum256([]byte(keyAuth))
	want := base64.RawURLEncoding.EncodeToString(digest[:])
	if pending.TxtRecords[0].Value != want {
		t.Fatalf("digest %s want %s", pending.TxtRecords[0].Value, want)
	}
	// Serialize/deserialize pending (as encrypted storage would).
	raw, _ := json.Marshal(pending)
	var restored PendingOrder
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := client.Complete(context.Background(), &restored)
	if err != nil {
		t.Fatal(err)
	}
	info, err := ValidateCertKey(certPEM, keyPEM, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	foundWildcard := false
	for _, n := range info.DNSNames {
		if n == "*.example.com" {
			foundWildcard = true
		}
	}
	if !foundWildcard {
		t.Fatalf("SANs %v", info.DNSNames)
	}
	if _, err := ValidateCertKey(certPEM, keyPEM, "sub.example.com"); err != nil {
		t.Fatalf("wildcard coverage: %v", err)
	}
}

func TestAcmeArvanProviderFlow(t *testing.T) {
	_, acmeSrv := newFakeACME(t)
	arvanFake := &fakeArvan{}
	arvanSrv := httptest.NewServer(arvanFake.handler())
	defer arvanSrv.Close()
	client := &AcmeClient{
		DirectoryURL:        acmeSrv.URL + "/directory",
		PollInterval:        10 * time.Millisecond,
		PollTimeout:         10 * time.Second,
		PropagationTimeout:  5 * time.Second,
		PropagationInterval: 10 * time.Millisecond,
		LookupTXT: func(ctx context.Context, name string) ([]string, error) {
			arvanFake.mu.Lock()
			defer arvanFake.mu.Unlock()
			return append([]string{}, arvanFake.values...), nil
		},
	}
	provider := &ArvanProvider{
		Client: &ArvanClient{BaseURL: arvanSrv.URL, Token: "tok"},
		Zone:   "example.com",
		Domain: "example.com",
	}
	certPEM, keyPEM, pending, err := client.IssueWithProvider(
		context.Background(), "example.com", "", true, "", provider)
	if err != nil {
		t.Fatal(err)
	}
	if pending.AccountKeyPEM == "" {
		t.Fatal("account key not returned")
	}
	if _, err := ValidateCertKey(certPEM, keyPEM, "example.com"); err != nil {
		t.Fatal(err)
	}
	arvanFake.mu.Lock()
	defer arvanFake.mu.Unlock()
	if len(arvanFake.creates) != 2 || len(arvanFake.deletes) != 2 {
		t.Fatalf("creates %d deletes %d", len(arvanFake.creates), len(arvanFake.deletes))
	}
	for _, body := range arvanFake.creates {
		if body["name"] != "_acme-challenge" {
			t.Fatalf("arvan record name %v", body["name"])
		}
	}
}

func TestPairingStripsSSLBlobs(t *testing.T) {
	spec := testSpec()
	spec.SslDomain, spec.SslMethod = "example.com", "arvan"
	sec, _ := NewSecret()
	sec.ArvanTokenEnc = "encrypted-token-blob"
	sec.AcmeStateEnc = "encrypted-state-blob"
	code, err := EncodePairing(spec, sec)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, Prefix))
	if strings.Contains(string(raw), "encrypted-token-blob") ||
		strings.Contains(string(raw), "encrypted-state-blob") {
		t.Fatal("pairing leaks ssl blobs")
	}
	exit, sec2, err := DecodePairing(code, "")
	if err != nil {
		t.Fatal(err)
	}
	if sec2.ArvanTokenEnc != "" || sec2.AcmeStateEnc != "" || exit.SslDomain != "" {
		t.Fatal("exit spec/secret carries ssl state")
	}
}
