package openvpnserver

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CertPaths are the on-disk locations of the panel-managed CA and server cert.
type CertPaths struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string
	TLSCrypt   string
}

func serial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func writePEM(path, typ string, der []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	return os.WriteFile(path, data, perm)
}

func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("openvpn: %s is not PEM", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func readKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("openvpn: %s is not PEM", path)
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("openvpn: private key is not RSA")
	}
	return key, nil
}

func certUsable(cert *x509.Certificate, serverAddress string) bool {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter.Add(-24*time.Hour)) {
		return false
	}
	if serverAddress == "" {
		return true
	}
	return cert.VerifyHostname(serverAddress) == nil
}

// EnsureCerts creates the CA and a server cert for serverAddress when
// missing or unusable, and returns the CA PEM for client profiles.
func EnsureCerts(paths CertPaths, serverAddress, caName string) ([]byte, error) {
	if caName == "" {
		caName = "3x-ui OpenVPN CA"
	}
	caCert, caErr := readCert(paths.CACert)
	caKey, keyErr := readKey(paths.CAKey)
	if caErr != nil || keyErr != nil || !certUsable(caCert, "") || !caCert.IsCA {
		var err error
		caCert, caKey, err = createCA(paths, caName)
		if err != nil {
			return nil, err
		}
		// A new CA invalidates the old server cert chain.
		_ = os.Remove(paths.ServerCert)
		_ = os.Remove(paths.ServerKey)
	}

	serverCert, err := readCert(paths.ServerCert)
	if err != nil || !certUsable(serverCert, serverAddress) {
		if err := createServerCert(paths, caCert, caKey, serverAddress); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(paths.CACert)
}

func createCA(paths CertPaths, caName string) (*x509.Certificate, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	id, err := serial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          id,
		Subject:               pkix.Name{CommonName: caName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	if err := writePEM(paths.CACert, "CERTIFICATE", der, 0o644); err != nil {
		return nil, nil, err
	}
	if err := writePEM(paths.CAKey, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), 0o600); err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func createServerCert(paths CertPaths, caCert *x509.Certificate, caKey *rsa.PrivateKey, serverAddress string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	id, err := serial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          id,
		Subject:               pkix.Name{CommonName: serverAddress},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(serverAddress); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{serverAddress}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(paths.ServerCert, "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	return writePEM(paths.ServerKey, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), 0o600)
}

const (
	tlsCryptHeader = "-----BEGIN OpenVPN Static key V1-----"
	tlsCryptFooter = "-----END OpenVPN Static key V1-----"
)

// GenerateTLSCryptKey renders a fresh 2048-bit OpenVPN static key, the
// format `openvpn --genkey secret` produces.
func GenerateTLSCryptKey() (string, error) {
	raw := make([]byte, 256)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	encoded := hex.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("#\n# 2048 bit OpenVPN static key\n#\n")
	b.WriteString(tlsCryptHeader + "\n")
	for len(encoded) > 0 {
		line := encoded
		if len(line) > 32 {
			line = line[:32]
		}
		b.WriteString(line + "\n")
		encoded = encoded[len(line):]
	}
	b.WriteString(tlsCryptFooter + "\n")
	return b.String(), nil
}

// ValidTLSCryptKey reports whether data is a well-formed static key.
func ValidTLSCryptKey(data string) bool {
	lines := strings.Split(strings.TrimSpace(data), "\n")
	var hexDigits strings.Builder
	inside := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		switch {
		case line == tlsCryptHeader:
			inside = true
		case line == tlsCryptFooter:
			inside = false
		case inside:
			hexDigits.WriteString(line)
		}
	}
	decoded, err := hex.DecodeString(hexDigits.String())
	return err == nil && len(decoded) == 256
}

// EnsureTLSCryptKey returns the tls-crypt static key at path, generating
// and persisting one (0600) when missing or malformed. Rotating it would
// invalidate every issued .ovpn profile, so a valid key is kept forever.
func EnsureTLSCryptKey(path string) (string, error) {
	if data, err := os.ReadFile(path); err == nil && ValidTLSCryptKey(string(data)) {
		return string(data), nil
	}
	key, err := GenerateTLSCryptKey()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		return "", err
	}
	return key, nil
}
