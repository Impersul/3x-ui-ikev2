package vlessreverse

// SSL acquisition/transfer for VLESS Reverse entry profiles:
// cert/key validation + install, password-encrypted transfer bundles,
// AES-256-GCM secret blobs, Arvan DNS API and a stdlib ACME DNS-01
// client (see ssl_acme.go). No shelling out; panel acme.sh untouched.
// Secrets (tokens, keys, passwords, transfer codes) are never logged
// or embedded in errors.

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

// ---- domain helpers ----

// NormalizeDomain lowercases, trims space/trailing dot and "*." prefix.
func NormalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	return d
}

// ValidateDomain is a light sanity check (labels, chars, has a dot).
func ValidateDomain(d string) error {
	d = NormalizeDomain(d)
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return fmt.Errorf("domain must be a fully qualified domain name")
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("domain %q is not valid", d)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("domain %q is not valid", d)
			}
		}
	}
	return nil
}

var twoLevelSuffixes = map[string]bool{
	"co.ir": true, "ac.ir": true, "gov.ir": true, "org.ir": true,
	"net.ir": true, "id.ir": true, "sch.ir": true,
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.br": true, "co.jp": true, "co.kr": true, "com.cn": true,
	"com.tw": true, "com.tr": true, "co.in": true, "com.mx": true,
	"com.ar": true, "com.co": true, "co.za": true, "com.sg": true,
	"com.hk": true, "co.nz": true, "com.pl": true, "com.ru": true,
}

// RegistrableZone strips labels to the registrable domain, handling
// common two-level public suffixes (co.ir etc.) minimally. Callers may
// pass an explicit zone to override (e.g. delegated sub-zones).
func RegistrableZone(domain string) string {
	labels := strings.Split(NormalizeDomain(domain), ".")
	if len(labels) <= 2 {
		return strings.Join(labels, ".")
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	if twoLevelSuffixes[last2] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

// ChallengeTXTName is the full _acme-challenge FQDN for a domain.
// Apex and wildcard share the same name (two TXT values).
func ChallengeTXTName(domain string) string {
	return "_acme-challenge." + NormalizeDomain(domain)
}

// TXTRecordNameRelative is the record name relative to zone, as DNS
// provider APIs (Arvan) expect: "_acme-challenge" at apex,
// "_acme-challenge.sub" for sub.zone.
func TXTRecordNameRelative(domain, zone string) string {
	domain, zone = NormalizeDomain(domain), NormalizeDomain(zone)
	if domain == zone {
		return "_acme-challenge"
	}
	if strings.HasSuffix(domain, "."+zone) {
		return "_acme-challenge." + strings.TrimSuffix(domain, "."+zone)
	}
	return ChallengeTXTName(domain)
}

// ---- cert/key validation & install ----

type CertInfo struct {
	Expiry   int64    `json:"certExpiry"`
	Issuer   string   `json:"certIssuer"`
	DNSNames []string `json:"dnsNames,omitempty"`
}

func parsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("private key is not valid PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, fmt.Errorf("private key type is not supported")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("private key could not be parsed (ECDSA, RSA or Ed25519 expected)")
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ab, err1 := x509.MarshalPKIXPublicKey(a)
	bb, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

// ValidateCertKey checks the leaf cert covers domain (exact or
// wildcard *.parent; skipped when domain empty), the key matches the
// leaf (ECDSA/RSA/Ed25519), and the cert is currently valid.
func ValidateCertKey(certPEM, keyPEM []byte, domain string) (*CertInfo, error) {
	return validateCertKeyAt(certPEM, keyPEM, domain, time.Now())
}

func validateCertKeyAt(certPEM, keyPEM []byte, domain string, now time.Time) (*CertInfo, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("certificate is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificate could not be parsed")
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate expired on %s", leaf.NotAfter.Format("2006-01-02"))
	}
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("certificate is not valid before %s", leaf.NotBefore.Format("2006-01-02"))
	}
	if d := NormalizeDomain(domain); d != "" {
		if err := leaf.VerifyHostname(d); err != nil {
			return nil, fmt.Errorf("certificate does not cover domain %s (covers: %s)",
				d, strings.Join(leaf.DNSNames, ", "))
		}
	}
	signer, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(leaf.PublicKey, signer.Public()) {
		return nil, fmt.Errorf("private key does not match certificate")
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}
	return &CertInfo{Expiry: leaf.NotAfter.Unix(), Issuer: issuer, DNSNames: leaf.DNSNames}, nil
}

// ParseCertInfo returns leaf expiry/issuer without validity checks
// (for status display of expired certs).
func ParseCertInfo(certPEM []byte) (*CertInfo, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("certificate is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificate could not be parsed")
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}
	return &CertInfo{Expiry: leaf.NotAfter.Unix(), Issuer: issuer, DNSNames: leaf.DNSNames}, nil
}

// InstallCert atomically writes fullchain.pem (0644) and privkey.pem
// (0600) into dir (0700). Returns the two file paths.
func InstallCert(dir string, certPEM, keyPEM []byte) (string, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create cert directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	certFile := filepath.Join(dir, "fullchain.pem")
	keyFile := filepath.Join(dir, "privkey.pem")
	if err := atomicWrite(keyFile, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	if err := atomicWrite(certFile, certPEM, 0o644); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func atomicWrite(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install %s: %w", filepath.Base(path), err)
	}
	_ = os.Chmod(path, perm)
	return nil
}

// ---- secret blob encryption (AES-256-GCM, key file 0600) ----

// LoadOrCreateSSLKey reads a 32-byte raw key file, creating it with
// mode 0600 (and parent dir 0700) on demand.
func LoadOrCreateSSLKey(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if len(raw) != 32 {
			return nil, fmt.Errorf("ssl key file %s is damaged", filepath.Base(path))
		}
		return raw, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		// Lost a race: read the winner's key.
		if raw, rerr := os.ReadFile(path); rerr == nil && len(raw) == 32 {
			return raw, nil
		}
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return key, nil
}

func gcmSeal(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func gcmOpen(key, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, fmt.Errorf("encrypted blob is damaged")
	}
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
}

// EncryptBlob returns base64(nonce|ciphertext) for DB secret columns.
func EncryptBlob(key, plain []byte) (string, error) {
	sealed, err := gcmSeal(key, plain)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptBlob reverses EncryptBlob. Errors never echo the blob.
func DecryptBlob(key []byte, enc string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return nil, fmt.Errorf("encrypted blob is damaged")
	}
	plain, err := gcmOpen(key, raw)
	if err != nil {
		return nil, fmt.Errorf("encrypted blob could not be decrypted")
	}
	return plain, nil
}

// WriteEncryptedFile atomically writes plain encrypted (0600).
func WriteEncryptedFile(path string, key, plain []byte) error {
	sealed, err := gcmSeal(key, plain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicWrite(path, sealed, 0o600)
}

// ReadEncryptedFile reads a WriteEncryptedFile file.
func ReadEncryptedFile(path string, key []byte) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, err := gcmOpen(key, raw)
	if err != nil {
		return nil, fmt.Errorf("encrypted file %s could not be decrypted", filepath.Base(path))
	}
	return plain, nil
}

// ---- transfer bundle (xuicert1-...) ----

const TransferPrefix = "xuicert1-"

const transferPBKDF2Iterations = 210000

type TransferPayload struct {
	Domain    string `json:"domain"`
	Cert      string `json:"cert"`
	Key       string `json:"key"`
	IssuedAt  int64  `json:"issuedAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

// EncodeTransfer packs cert+key into a password-encrypted code valid
// 24h. Password must be at least 8 characters.
func EncodeTransfer(domain string, certPEM, keyPEM []byte, password string) (string, int64, error) {
	return encodeTransferAt(domain, certPEM, keyPEM, password, time.Now())
}

func encodeTransferAt(domain string, certPEM, keyPEM []byte, password string, now time.Time) (string, int64, error) {
	if len(password) < 8 {
		return "", 0, fmt.Errorf("transfer password must be at least 8 characters")
	}
	payload := TransferPayload{
		Domain: NormalizeDomain(domain), Cert: string(certPEM), Key: string(keyPEM),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", 0, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", 0, err
	}
	key := pbkdf2.Key([]byte(password), salt, transferPBKDF2Iterations, 32, sha256.New)
	sealed, err := gcmSeal(key, raw)
	if err != nil {
		return "", 0, err
	}
	blob := append(append([]byte{}, salt...), sealed...)
	return TransferPrefix + base64.RawURLEncoding.EncodeToString(blob), payload.ExpiresAt, nil
}

// DecodeTransfer validates prefix, password, tampering and expiry.
// Errors never echo the code or password.
func DecodeTransfer(code, password string) (*TransferPayload, error) {
	return decodeTransferAt(code, password, time.Now())
}

func decodeTransferAt(code, password string, now time.Time) (*TransferPayload, error) {
	if len(password) < 8 {
		return nil, fmt.Errorf("transfer password must be at least 8 characters")
	}
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, TransferPrefix) {
		return nil, fmt.Errorf("transfer code must start with %s", TransferPrefix)
	}
	blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, TransferPrefix))
	if err != nil || len(blob) <= 16 {
		return nil, fmt.Errorf("transfer code is damaged")
	}
	salt, sealed := blob[:16], blob[16:]
	key := pbkdf2.Key([]byte(password), salt, transferPBKDF2Iterations, 32, sha256.New)
	raw, err := gcmOpen(key, sealed)
	if err != nil {
		return nil, fmt.Errorf("transfer code could not be decrypted (wrong password or damaged code)")
	}
	var payload TransferPayload
	if json.Unmarshal(raw, &payload) != nil || payload.Cert == "" || payload.Key == "" {
		return nil, fmt.Errorf("transfer code is damaged")
	}
	if now.Unix() > payload.ExpiresAt {
		return nil, fmt.Errorf("transfer code expired; export a new one")
	}
	return &payload, nil
}

// RenewalDue reports whether a cert expiry is inside the renewal
// window (default 30 days). Unknown expiry (0) is not due.
func RenewalDue(expiry int64, now time.Time, window time.Duration) bool {
	if expiry <= 0 {
		return false
	}
	if window <= 0 {
		window = 30 * 24 * time.Hour
	}
	return time.Unix(expiry, 0).Before(now.Add(window))
}
