package service

// SSL acquisition/transfer for VLESS Reverse entry profiles.
//
// Source of truth for SSL secrets/state is the managed directory
//   <DB folder>/vlessreverse-certs/<profile name>/
//     fullchain.pem 0644, privkey.pem 0600, meta.json (non-secret),
//     token.enc / pending.enc / account.enc 0600 (AES-256-GCM,
//     key <DB folder>/vlessreverse-ssl.key 0600)
// This works pre-create (no profile row yet). When a profile exists,
// spec cert/domain/method/expiry are mirrored into the profile and
// token/state blobs mirrored into Secret.ArvanTokenEnc/AcmeStateEnc.
// Tokens, keys, passwords and transfer codes are never returned
// (except an explicitly requested export code) or logged.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vlessreverse"
)

// Test hooks / overrides.
var (
	vlessReverseSSLBaseDir string // default config.GetDBFolderPath()
	vlessReverseArvanBase  string // default Arvan production API
	newVlessReverseAcme    = func() *vlessreverse.AcmeClient {
		// XUI_VLESSREV_ACME_DIRECTORY allows LE staging for testing.
		return &vlessreverse.AcmeClient{
			DirectoryURL: os.Getenv("XUI_VLESSREV_ACME_DIRECTORY"),
		}
	}
	vlessReverseSSLmu       sync.Mutex
	vlessReverseRenewOnce   sync.Once
	vlessReverseRenewWindow = 30 * 24 * time.Hour
)

type VlessReverseSslIssueRequest struct {
	Name       string `json:"name"`
	ProfileID  int    `json:"profileId"`
	Domain     string `json:"domain"`
	Email      string `json:"email,omitempty"`
	Method     string `json:"method"` // arvan|manual
	ArvanToken string `json:"arvanToken,omitempty"`
	Wildcard   bool   `json:"wildcard,omitempty"`
	Zone       string `json:"zone,omitempty"`
}

type VlessReverseSslVerifyRequest struct {
	Name      string `json:"name"`
	ProfileID int    `json:"profileId"`
}

type VlessReverseSslRenewRequest struct {
	Name      string `json:"name"`
	ProfileID int    `json:"profileId"`
}

type VlessReverseSslImportRequest struct {
	Name         string `json:"name"`
	ProfileID    int    `json:"profileId"`
	Domain       string `json:"domain,omitempty"`
	Method       string `json:"method,omitempty"` // import|paste (inferred if empty)
	TransferCode string `json:"transferCode,omitempty"`
	Password     string `json:"password,omitempty"`
	CertPEM      string `json:"certPem,omitempty"`
	KeyPEM       string `json:"keyPem,omitempty"`
}

type VlessReverseSslExportRequest struct {
	ProfileID int    `json:"profileId,omitempty"`
	Domain    string `json:"domain,omitempty"`
	CertFile  string `json:"certFile,omitempty"`
	KeyFile   string `json:"keyFile,omitempty"`
	Password  string `json:"password"`
}

type VlessReverseSslStatusRequest struct {
	Name      string `json:"name"`
	ProfileID int    `json:"profileId"`
}

// VlessReverseSslResult: Status "issued" (certFile/keyFile valid) or
// "pending-txt" (publish txtRecords, then POST /ssl/verify;
// certFile/keyFile empty until issued).
type VlessReverseSslResult struct {
	Status     string                   `json:"status"`
	Name       string                   `json:"name"`
	ProfileID  int                      `json:"profileId,omitempty"`
	Domain     string                   `json:"domain"`
	Method     string                   `json:"method"`
	CertFile   string                   `json:"certFile,omitempty"`
	KeyFile    string                   `json:"keyFile,omitempty"`
	CertExpiry int64                    `json:"expiry,omitempty"`
	CertIssuer string                   `json:"issuer,omitempty"`
	Wildcard   bool                     `json:"wildcard,omitempty"`
	TxtRecords []vlessreverse.TxtRecord `json:"txtRecords,omitempty"`
}

type VlessReverseSslExportResult struct {
	Code      string `json:"code"`
	Domain    string `json:"domain"`
	ExpiresAt int64  `json:"expiresAt"`
}

type VlessReverseSslStatus struct {
	Name       string                   `json:"name"`
	ProfileID  int                      `json:"profileId,omitempty"`
	Domain     string                   `json:"domain,omitempty"`
	Method     string                   `json:"method,omitempty"`
	Email      string                   `json:"email,omitempty"`
	Wildcard   bool                     `json:"wildcard,omitempty"`
	CertFile   string                   `json:"certFile,omitempty"`
	KeyFile    string                   `json:"keyFile,omitempty"`
	CertExpiry int64                    `json:"expiry,omitempty"`
	CertIssuer string                   `json:"issuer,omitempty"`
	DaysLeft   int                      `json:"daysLeft"`
	Pending    bool                     `json:"pending"`
	TxtRecords []vlessreverse.TxtRecord `json:"txtRecords,omitempty"`
}

// sslMeta is the non-secret managed-dir metadata (pre-create state).
type sslMeta struct {
	Domain    string `json:"domain"`
	Method    string `json:"method"`
	Email     string `json:"email,omitempty"`
	Wildcard  bool   `json:"wildcard,omitempty"`
	Zone      string `json:"zone,omitempty"`
	Expiry    int64  `json:"certExpiry,omitempty"`
	Issuer    string `json:"certIssuer,omitempty"`
	CertFile  string `json:"certFile,omitempty"`
	KeyFile   string `json:"keyFile,omitempty"`
	UpdatedAt int64  `json:"updatedAt"`
}

func sslBaseDir() string {
	if vlessReverseSSLBaseDir != "" {
		return vlessReverseSSLBaseDir
	}
	return config.GetDBFolderPath()
}

func sslManagedDir(name string) (string, error) {
	if !vlessreverse.ValidProfileName(name) {
		return "", fmt.Errorf("name must be lowercase letters, digits, dashes (max 32)")
	}
	return filepath.Join(sslBaseDir(), "vlessreverse-certs", name), nil
}

func sslKey() ([]byte, error) {
	return vlessreverse.LoadOrCreateSSLKey(
		filepath.Join(sslBaseDir(), "vlessreverse-ssl.key"))
}

func sslWriteEnc(dir, file string, plain []byte) error {
	key, err := sslKey()
	if err != nil {
		return err
	}
	return vlessreverse.WriteEncryptedFile(filepath.Join(dir, file), key, plain)
}

func sslReadEnc(dir, file string) ([]byte, bool) {
	key, err := sslKey()
	if err != nil {
		return nil, false
	}
	plain, err := vlessreverse.ReadEncryptedFile(filepath.Join(dir, file), key)
	if err != nil {
		return nil, false
	}
	return plain, true
}

func sslWriteMeta(dir string, meta *sslMeta) error {
	meta.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".meta.tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "meta.json"))
}

func sslReadMeta(dir string) *sslMeta {
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return &sslMeta{}
	}
	var meta sslMeta
	if json.Unmarshal(raw, &meta) != nil {
		return &sslMeta{}
	}
	return &meta
}

// resolveSSLTarget maps name/profileId to managed dir + optional row.
// Pre-create: profileId 0, name required. With profileId the profile
// name wins.
func (s *VlessReverseService) resolveSSLTarget(name string, profileID int) (
	dir string, row *model.VlessReverseProfile, spec *vlessreverse.Spec, sec *vlessreverse.Secret, err error,
) {
	if profileID > 0 {
		row, spec, sec, err = s.row(profileID)
		if err != nil {
			return "", nil, nil, nil, err
		}
		if spec.Role != vlessreverse.RoleEntry {
			return "", nil, nil, nil, fmt.Errorf("ssl certificates belong to the entry (Iran) profile")
		}
		name = spec.Name
	}
	dir, err = sslManagedDir(strings.TrimSpace(name))
	if err != nil {
		return "", nil, nil, nil, err
	}
	return dir, row, spec, sec, nil
}

// applySSLToProfile mirrors issued cert info into the profile,
// re-provisions inbounds and restarts Xray.
func (s *VlessReverseService) applySSLToProfile(
	row *model.VlessReverseProfile, spec *vlessreverse.Spec, sec *vlessreverse.Secret,
	dir, domain, method, email, certFile, keyFile string, info *vlessreverse.CertInfo,
) error {
	spec.SslDomain, spec.SslMethod = domain, method
	if email != "" {
		spec.SslEmail = email
	}
	spec.CertFile, spec.KeyFile = certFile, keyFile
	if info != nil {
		spec.CertExpiry, spec.CertIssuer = info.Expiry, info.Issuer
	}
	s.mirrorSSLBlobs(dir, sec)
	if err := s.provision(spec, sec, row.Enabled); err != nil {
		return err
	}
	return s.saveRow(row, spec, sec)
}

// mirrorSSLBlobs copies managed-dir token/pending into Secret blobs.
func (s *VlessReverseService) mirrorSSLBlobs(dir string, sec *vlessreverse.Secret) {
	key, err := sslKey()
	if err != nil {
		return
	}
	if plain, ok := sslReadEnc(dir, "token.enc"); ok {
		if enc, err := vlessreverse.EncryptBlob(key, plain); err == nil {
			sec.ArvanTokenEnc = enc
		}
	}
	if plain, ok := sslReadEnc(dir, "pending.enc"); ok {
		if enc, err := vlessreverse.EncryptBlob(key, plain); err == nil {
			sec.AcmeStateEnc = enc
		}
	} else {
		sec.AcmeStateEnc = ""
	}
}

// adoptSSLFiles is called on profile Create/Update: if SSL was
// issued/imported pre-create under this name, mirror token/state
// blobs and fill expiry/issuer from meta when the form left them out.
func (s *VlessReverseService) adoptSSLFiles(spec *vlessreverse.Spec, sec *vlessreverse.Secret) {
	if spec.Role != vlessreverse.RoleEntry || sec == nil {
		return
	}
	dir, err := sslManagedDir(spec.Name)
	if err != nil {
		return
	}
	if _, err := os.Stat(dir); err != nil {
		return // nothing pre-issued; don't create key files needlessly
	}
	meta := sslReadMeta(dir)
	if spec.SslDomain == "" {
		spec.SslDomain = meta.Domain
	}
	if spec.SslMethod == "" {
		spec.SslMethod = meta.Method
	}
	if spec.SslEmail == "" {
		spec.SslEmail = meta.Email
	}
	if spec.CertExpiry == 0 {
		spec.CertExpiry = meta.Expiry
	}
	if spec.CertIssuer == "" {
		spec.CertIssuer = meta.Issuer
	}
	s.mirrorSSLBlobs(dir, sec)
}

// installAndFinish validates + installs a cert/key pair, updates
// meta and (if profile) re-provisions. Returns the issued result.
func (s *VlessReverseService) installAndFinish(
	dir string, row *model.VlessReverseProfile, spec *vlessreverse.Spec, sec *vlessreverse.Secret,
	name string, profileID int, domain, method, email string, wildcard bool, zone string,
	certPEM, keyPEM []byte,
) (*VlessReverseSslResult, error) {
	info, err := vlessreverse.ValidateCertKey(certPEM, keyPEM, domain)
	if err != nil {
		return nil, err
	}
	certFile, keyFile, err := vlessreverse.InstallCert(dir, certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	meta := sslReadMeta(dir)
	meta.Domain, meta.Method, meta.Wildcard, meta.Zone = domain, method, wildcard, zone
	if email != "" {
		meta.Email = email
	}
	meta.Expiry, meta.Issuer = info.Expiry, info.Issuer
	meta.CertFile, meta.KeyFile = certFile, keyFile
	_ = sslWriteMeta(dir, meta)
	_ = os.Remove(filepath.Join(dir, "pending.enc"))
	if row != nil {
		if err := s.applySSLToProfile(row, spec, sec, dir, domain, method, email, certFile, keyFile, info); err != nil {
			return nil, fmt.Errorf("certificate installed but profile update failed: %w", err)
		}
	}
	return &VlessReverseSslResult{
		Status: "issued", Name: name, ProfileID: profileID,
		Domain: domain, Method: method, CertFile: certFile, KeyFile: keyFile,
		CertExpiry: info.Expiry, CertIssuer: info.Issuer, Wildcard: wildcard,
	}, nil
}

func (s *VlessReverseService) SslIssue(ctx context.Context, req VlessReverseSslIssueRequest) (*VlessReverseSslResult, error) {
	vlessReverseSSLmu.Lock()
	defer vlessReverseSSLmu.Unlock()
	return s.sslIssueLocked(ctx, req)
}

func (s *VlessReverseService) sslIssueLocked(ctx context.Context, req VlessReverseSslIssueRequest) (*VlessReverseSslResult, error) {
	dir, row, spec, sec, err := s.resolveSSLTarget(req.Name, req.ProfileID)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(dir)
	domain := vlessreverse.NormalizeDomain(req.Domain)
	if err := vlessreverse.ValidateDomain(domain); err != nil {
		return nil, err
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != "arvan" && method != "manual" {
		return nil, fmt.Errorf("ssl method must be arvan or manual for issuance")
	}
	email := strings.TrimSpace(req.Email)
	if email == "" && spec != nil {
		email = spec.SslEmail
	}
	accountKeyPEM := ""
	if plain, ok := sslReadEnc(dir, "account.enc"); ok {
		accountKeyPEM = string(plain)
	}
	acme := newVlessReverseAcme()

	if method == "manual" {
		pending, err := acme.Start(ctx, domain, email, req.Wildcard, accountKeyPEM)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(pending)
		if err := sslWriteEnc(dir, "pending.enc", raw); err != nil {
			return nil, err
		}
		_ = sslWriteEnc(dir, "account.enc", []byte(pending.AccountKeyPEM))
		meta := sslReadMeta(dir)
		meta.Domain, meta.Method, meta.Wildcard = domain, method, req.Wildcard
		if email != "" {
			meta.Email = email
		}
		_ = sslWriteMeta(dir, meta)
		if row != nil {
			spec.SslDomain, spec.SslMethod = domain, method
			if email != "" {
				spec.SslEmail = email
			}
			s.mirrorSSLBlobs(dir, sec)
			if err := s.saveRow(row, spec, sec); err != nil {
				return nil, err
			}
		}
		return &VlessReverseSslResult{
			Status: "pending-txt", Name: name, ProfileID: req.ProfileID,
			Domain: domain, Method: method, Wildcard: req.Wildcard,
			TxtRecords: pending.TxtRecords,
		}, nil
	}

	// Arvan automated DNS-01.
	token := strings.TrimSpace(req.ArvanToken)
	if token == "" {
		if plain, ok := sslReadEnc(dir, "token.enc"); ok {
			token = string(plain)
		}
	}
	if token == "" {
		return nil, fmt.Errorf("arvan api token is required")
	}
	zone := vlessreverse.NormalizeDomain(req.Zone)
	if zone == "" {
		zone = vlessreverse.RegistrableZone(domain)
	}
	provider := &vlessreverse.ArvanProvider{
		Client: &vlessreverse.ArvanClient{BaseURL: vlessReverseArvanBase, Token: token},
		Zone:   zone,
		Domain: domain,
	}
	certPEM, keyPEM, pending, err := acme.IssueWithProvider(ctx, domain, email, req.Wildcard, accountKeyPEM, provider)
	if pending != nil && pending.AccountKeyPEM != "" {
		_ = sslWriteEnc(dir, "account.enc", []byte(pending.AccountKeyPEM))
	}
	if err != nil {
		return nil, err
	}
	// Token proven working; store encrypted for renewal.
	if err := sslWriteEnc(dir, "token.enc", []byte(token)); err != nil {
		return nil, err
	}
	return s.installAndFinish(dir, row, spec, sec, name, req.ProfileID,
		domain, method, email, req.Wildcard, zone, certPEM, keyPEM)
}

// SslVerify completes a manual pending order after TXT publication.
func (s *VlessReverseService) SslVerify(ctx context.Context, req VlessReverseSslVerifyRequest) (*VlessReverseSslResult, error) {
	vlessReverseSSLmu.Lock()
	defer vlessReverseSSLmu.Unlock()
	dir, row, spec, sec, err := s.resolveSSLTarget(req.Name, req.ProfileID)
	if err != nil {
		return nil, err
	}
	raw, ok := sslReadEnc(dir, "pending.enc")
	if !ok && sec != nil && sec.AcmeStateEnc != "" {
		if key, kerr := sslKey(); kerr == nil {
			if plain, derr := vlessreverse.DecryptBlob(key, sec.AcmeStateEnc); derr == nil {
				raw, ok = plain, true
			}
		}
	}
	if !ok {
		return nil, fmt.Errorf("no pending manual ssl order for this profile; start issuance first")
	}
	var pending vlessreverse.PendingOrder
	if json.Unmarshal(raw, &pending) != nil {
		return nil, fmt.Errorf("pending manual ssl order is damaged; start issuance again")
	}
	acme := newVlessReverseAcme()
	certPEM, keyPEM, err := acme.Complete(ctx, &pending)
	if err != nil {
		return nil, err
	}
	_ = sslWriteEnc(dir, "account.enc", []byte(pending.AccountKeyPEM))
	meta := sslReadMeta(dir)
	return s.installAndFinish(dir, row, spec, sec, filepath.Base(dir), req.ProfileID,
		pending.Domain, "manual", pending.Email, pending.Wildcard, meta.Zone, certPEM, keyPEM)
}

// SslImport installs a transfer code or pasted cert/key PEM.
func (s *VlessReverseService) SslImport(req VlessReverseSslImportRequest) (*VlessReverseSslResult, error) {
	vlessReverseSSLmu.Lock()
	defer vlessReverseSSLmu.Unlock()
	dir, row, spec, sec, err := s.resolveSSLTarget(req.Name, req.ProfileID)
	if err != nil {
		return nil, err
	}
	domain := vlessreverse.NormalizeDomain(req.Domain)
	method := strings.ToLower(strings.TrimSpace(req.Method))
	var certPEM, keyPEM []byte
	if strings.TrimSpace(req.TransferCode) != "" {
		payload, err := vlessreverse.DecodeTransfer(req.TransferCode, req.Password)
		if err != nil {
			return nil, err
		}
		if domain == "" {
			domain = payload.Domain
		}
		certPEM, keyPEM = []byte(payload.Cert), []byte(payload.Key)
		if method == "" {
			method = "import"
		}
	} else {
		if strings.TrimSpace(req.CertPEM) == "" || strings.TrimSpace(req.KeyPEM) == "" {
			return nil, fmt.Errorf("provide a transfer code or certPem + keyPem")
		}
		certPEM, keyPEM = []byte(req.CertPEM), []byte(req.KeyPEM)
		if method == "" {
			method = "paste"
		}
	}
	if method != "import" && method != "paste" {
		return nil, fmt.Errorf("ssl method must be import or paste")
	}
	if domain != "" {
		if err := vlessreverse.ValidateDomain(domain); err != nil {
			return nil, err
		}
	} else if info, err := vlessreverse.ParseCertInfo(certPEM); err == nil {
		for _, n := range info.DNSNames {
			if !strings.HasPrefix(n, "*.") {
				domain = n
				break
			}
		}
		if domain == "" && len(info.DNSNames) > 0 {
			domain = vlessreverse.NormalizeDomain(info.DNSNames[0])
		}
	}
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	meta := sslReadMeta(dir)
	return s.installAndFinish(dir, row, spec, sec, filepath.Base(dir), req.ProfileID,
		domain, method, "", meta.Wildcard, meta.Zone, certPEM, keyPEM)
}

// SslExport creates a password-encrypted transfer code (24h) from a
// profile's cert or explicit cert/key file paths.
func (s *VlessReverseService) SslExport(req VlessReverseSslExportRequest) (*VlessReverseSslExportResult, error) {
	domain := vlessreverse.NormalizeDomain(req.Domain)
	certFile, keyFile := strings.TrimSpace(req.CertFile), strings.TrimSpace(req.KeyFile)
	if req.ProfileID > 0 {
		_, spec, _, err := s.row(req.ProfileID)
		if err != nil {
			return nil, err
		}
		if certFile == "" {
			certFile = spec.CertFile
		}
		if keyFile == "" {
			keyFile = spec.KeyFile
		}
		if domain == "" {
			domain = spec.SslDomain
		}
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("certFile and keyFile are required")
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read certificate file")
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read key file")
	}
	info, err := vlessreverse.ValidateCertKey(certPEM, keyPEM, domain)
	if err != nil {
		return nil, err
	}
	if domain == "" {
		for _, n := range info.DNSNames {
			if !strings.HasPrefix(n, "*.") {
				domain = n
				break
			}
		}
		if domain == "" && len(info.DNSNames) > 0 {
			domain = vlessreverse.NormalizeDomain(info.DNSNames[0])
		}
	}
	code, expiresAt, err := vlessreverse.EncodeTransfer(domain, certPEM, keyPEM, req.Password)
	if err != nil {
		return nil, err
	}
	return &VlessReverseSslExportResult{Code: code, Domain: domain, ExpiresAt: expiresAt}, nil
}

// SslStatus reports domain/method/expiry/pending for name or profile.
func (s *VlessReverseService) SslStatus(req VlessReverseSslStatusRequest) (*VlessReverseSslStatus, error) {
	dir, _, spec, _, err := s.resolveSSLTarget(req.Name, req.ProfileID)
	if err != nil {
		return nil, err
	}
	meta := sslReadMeta(dir)
	st := &VlessReverseSslStatus{
		Name: filepath.Base(dir), ProfileID: req.ProfileID,
		Domain: meta.Domain, Method: meta.Method, Email: meta.Email,
		Wildcard: meta.Wildcard, CertFile: meta.CertFile, KeyFile: meta.KeyFile,
		CertExpiry: meta.Expiry, CertIssuer: meta.Issuer,
	}
	if spec != nil {
		if spec.SslDomain != "" {
			st.Domain = spec.SslDomain
		}
		if spec.SslMethod != "" {
			st.Method = spec.SslMethod
		}
		if spec.SslEmail != "" {
			st.Email = spec.SslEmail
		}
		if spec.CertFile != "" {
			st.CertFile = spec.CertFile
		}
		if spec.KeyFile != "" {
			st.KeyFile = spec.KeyFile
		}
		if spec.CertExpiry != 0 {
			st.CertExpiry = spec.CertExpiry
		}
		if spec.CertIssuer != "" {
			st.CertIssuer = spec.CertIssuer
		}
	}
	if st.CertFile != "" && st.CertExpiry == 0 {
		if raw, err := os.ReadFile(st.CertFile); err == nil {
			if info, err := vlessreverse.ParseCertInfo(raw); err == nil {
				st.CertExpiry, st.CertIssuer = info.Expiry, info.Issuer
				if st.Domain == "" && len(info.DNSNames) > 0 {
					st.Domain = vlessreverse.NormalizeDomain(info.DNSNames[0])
				}
			}
		}
	}
	if st.CertExpiry > 0 {
		st.DaysLeft = int(time.Until(time.Unix(st.CertExpiry, 0)).Hours() / 24)
	}
	if raw, ok := sslReadEnc(dir, "pending.enc"); ok {
		var pending vlessreverse.PendingOrder
		if json.Unmarshal(raw, &pending) == nil {
			st.Pending = true
			st.TxtRecords = pending.TxtRecords
			if st.Domain == "" {
				st.Domain = pending.Domain
			}
			if st.Method == "" {
				st.Method = "manual"
			}
		}
	}
	return st, nil
}

// SslRenew re-issues via stored Arvan token, or starts a new manual
// pending order (returns TXT records). Import/paste/existing cannot
// auto-renew.
func (s *VlessReverseService) SslRenew(ctx context.Context, req VlessReverseSslRenewRequest) (*VlessReverseSslResult, error) {
	vlessReverseSSLmu.Lock()
	defer vlessReverseSSLmu.Unlock()
	dir, _, spec, _, err := s.resolveSSLTarget(req.Name, req.ProfileID)
	if err != nil {
		return nil, err
	}
	meta := sslReadMeta(dir)
	method, domain, email := meta.Method, meta.Domain, meta.Email
	if spec != nil {
		if spec.SslMethod != "" {
			method = spec.SslMethod
		}
		if spec.SslDomain != "" {
			domain = spec.SslDomain
		}
		if spec.SslEmail != "" {
			email = spec.SslEmail
		}
	}
	if domain == "" {
		return nil, fmt.Errorf("no ssl domain recorded for this profile; issue a certificate first")
	}
	switch method {
	case "arvan":
		if _, ok := sslReadEnc(dir, "token.enc"); !ok {
			return nil, fmt.Errorf("no stored arvan token; issue again with the token to enable renewal")
		}
		return s.sslIssueLocked(ctx, VlessReverseSslIssueRequest{
			Name: filepath.Base(dir), ProfileID: req.ProfileID,
			Domain: domain, Email: email, Method: "arvan",
			Wildcard: meta.Wildcard, Zone: meta.Zone,
		})
	case "manual":
		return s.sslIssueLocked(ctx, VlessReverseSslIssueRequest{
			Name: filepath.Base(dir), ProfileID: req.ProfileID,
			Domain: domain, Email: email, Method: "manual",
			Wildcard: meta.Wildcard, Zone: meta.Zone,
		})
	default:
		return nil, fmt.Errorf("ssl method %q cannot auto-renew; import or issue a new certificate", method)
	}
}

// startSSLAutoRenew launches the daily renewal checker once.
// Arvan profiles expiring within 30d renew automatically; manual /
// import / paste / existing only log a warning (no secrets logged).
func (s *VlessReverseService) startSSLAutoRenew() {
	vlessReverseRenewOnce.Do(func() {
		go func() {
			// Let initial Reconcile provisioning settle first.
			time.Sleep(2 * time.Minute)
			s.checkSSLRenewals(context.Background())
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				s.checkSSLRenewals(context.Background())
			}
		}()
	})
}

func (s *VlessReverseService) checkSSLRenewals(ctx context.Context) {
	var rows []model.VlessReverseProfile
	if database.GetDB().Find(&rows).Error != nil {
		return
	}
	now := time.Now()
	for i := range rows {
		if !rows[i].Enabled {
			continue
		}
		var spec vlessreverse.Spec
		if json.Unmarshal([]byte(rows[i].Spec), &spec) != nil || spec.Role != vlessreverse.RoleEntry {
			continue
		}
		expiry := spec.CertExpiry
		if expiry == 0 {
			if dir, err := sslManagedDir(spec.Name); err == nil {
				expiry = sslReadMeta(dir).Expiry
			}
		}
		if !vlessreverse.RenewalDue(expiry, now, vlessReverseRenewWindow) {
			continue
		}
		days := int(time.Until(time.Unix(expiry, 0)).Hours() / 24)
		if spec.SslMethod == "arvan" {
			logger.Infof("vless reverse %s: ssl cert expires in %dd, auto-renewing via arvan", spec.Name, days)
			if _, err := s.SslRenew(ctx, VlessReverseSslRenewRequest{ProfileID: rows[i].Id}); err != nil {
				logger.Warningf("vless reverse %s: ssl auto-renew failed: %v", spec.Name, err)
			} else {
				logger.Infof("vless reverse %s: ssl cert renewed", spec.Name)
			}
		} else {
			logger.Warningf("vless reverse %s: ssl cert (%s) expires in %dd; renew manually in the panel",
				spec.Name, spec.SslMethod, days)
		}
	}
}
