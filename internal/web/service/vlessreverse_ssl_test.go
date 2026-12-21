package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/vlessreverse"
)

func sslTestCert(t *testing.T, domain string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain, "*." + domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

// Pre-create flow (no DB/profile): paste import -> status -> export
// -> transfer import into another name -> renew refusal.
func TestVlessReverseSslPreCreateImportExport(t *testing.T) {
	old := vlessReverseSSLBaseDir
	vlessReverseSSLBaseDir = t.TempDir()
	defer func() { vlessReverseSSLBaseDir = old }()
	svc := NewVlessReverseService()
	certPEM, keyPEM := sslTestCert(t, "example.com")

	result, err := svc.SslImport(VlessReverseSslImportRequest{
		Name: "test-one", Domain: "example.com", CertPEM: certPEM, KeyPEM: keyPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "issued" || result.Method != "paste" || result.CertExpiry == 0 {
		t.Fatalf("result %+v", result)
	}
	if !strings.HasSuffix(result.CertFile, filepath.Join("vlessreverse-certs", "test-one", "fullchain.pem")) {
		t.Fatalf("certFile %s", result.CertFile)
	}
	st, err := os.Stat(result.KeyFile)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("keyFile perm %v %v", st, err)
	}

	status, err := svc.SslStatus(VlessReverseSslStatusRequest{Name: "test-one"})
	if err != nil {
		t.Fatal(err)
	}
	if status.Domain != "example.com" || status.Method != "paste" ||
		status.Pending || status.DaysLeft < 80 || status.DaysLeft > 90 {
		t.Fatalf("status %+v", status)
	}

	exported, err := svc.SslExport(VlessReverseSslExportRequest{
		Domain: "example.com", CertFile: result.CertFile, KeyFile: result.KeyFile,
		Password: "transfer-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(exported.Code, vlessreverse.TransferPrefix) {
		t.Fatal("export code prefix")
	}
	imported, err := svc.SslImport(VlessReverseSslImportRequest{
		Name: "test-two", TransferCode: exported.Code, Password: "transfer-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if imported.Method != "import" || imported.Domain != "example.com" || imported.Status != "issued" {
		t.Fatalf("imported %+v", imported)
	}
	if _, err := svc.SslImport(VlessReverseSslImportRequest{
		Name: "test-three", TransferCode: exported.Code, Password: "wrong-password",
	}); err == nil {
		t.Fatal("wrong transfer password accepted")
	}
	// Paste/import cannot auto-renew.
	if _, err := svc.SslRenew(context.Background(), VlessReverseSslRenewRequest{Name: "test-one"}); err == nil {
		t.Fatal("paste renew should fail")
	}
	// Domain mismatch rejected.
	if _, err := svc.SslImport(VlessReverseSslImportRequest{
		Name: "test-four", Domain: "other.example.org", CertPEM: certPEM, KeyPEM: keyPEM,
	}); err == nil {
		t.Fatal("domain mismatch accepted")
	}
	// Bad name / method / missing token errors.
	if _, err := svc.SslIssue(context.Background(), VlessReverseSslIssueRequest{
		Name: "../evil", Domain: "example.com", Method: "manual",
	}); err == nil {
		t.Fatal("path traversal name accepted")
	}
	if _, err := svc.SslIssue(context.Background(), VlessReverseSslIssueRequest{
		Name: "test-one", Domain: "example.com", Method: "arvan",
	}); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("missing arvan token err %v", err)
	}
	if _, err := svc.SslVerify(context.Background(), VlessReverseSslVerifyRequest{Name: "no-pending"}); err == nil {
		t.Fatal("verify without pending accepted")
	}
	// Encrypted managed-dir files create the SSL key file 0600 and
	// never contain plaintext.
	dir, err := sslManagedDir("test-one")
	if err != nil {
		t.Fatal(err)
	}
	if err := sslWriteEnc(dir, "token.enc", []byte("plain-token-value")); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "token.enc"))
	if err != nil || strings.Contains(string(raw), "plain-token-value") {
		t.Fatalf("token.enc leaks plaintext: %v", err)
	}
	st, err = os.Stat(filepath.Join(vlessReverseSSLBaseDir, "vlessreverse-ssl.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ssl key perm %v %v", st, err)
	}
}
