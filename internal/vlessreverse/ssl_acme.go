package vlessreverse

// Minimal stdlib ACME (RFC 8555) DNS-01 client for Let's Encrypt.
// ECDSA P-256 account + cert keys, JWS ES256 flattened serialization.
// Manual mode splits Start (returns TXT records + serializable
// pending state) from Complete (trigger/poll/finalize/download).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const DefaultAcmeDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"

// TxtRecord is one DNS-01 TXT record the user/provider must publish.
// Name is the full FQDN (apex and wildcard share it, two values).
type TxtRecord struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DNSProvider presents/cleans up challenge TXT records.
type DNSProvider interface {
	Present(ctx context.Context, rec TxtRecord) (id string, err error)
	Cleanup(ctx context.Context, rec TxtRecord, id string) error
}

// PendingOrder is the serializable manual-mode state. Contains
// private keys: store ONLY encrypted (pending.enc / AcmeStateEnc),
// never return it from an API or log it.
type PendingOrder struct {
	AccountKeyPEM string      `json:"accountKeyPem"`
	CertKeyPEM    string      `json:"certKeyPem"`
	AccountURL    string      `json:"accountUrl"`
	OrderURL      string      `json:"orderUrl"`
	FinalizeURL   string      `json:"finalizeUrl"`
	AuthzURLs     []string    `json:"authzUrls"`
	ChallengeURLs []string    `json:"challengeUrls"`
	TxtRecords    []TxtRecord `json:"txtRecords"`
	Domain        string      `json:"domain"`
	Wildcard      bool        `json:"wildcard"`
	Email         string      `json:"email,omitempty"`
	DirectoryURL  string      `json:"directoryUrl,omitempty"`
	CreatedAt     int64       `json:"createdAt"`
}

type AcmeClient struct {
	DirectoryURL string // default Let's Encrypt; overridable for tests
	HTTP         *http.Client
	// PollInterval/PollTimeout bound authz+order polling in Complete.
	PollInterval time.Duration
	PollTimeout  time.Duration
	// LookupTXT + propagation wait (Arvan mode). Injectable for tests.
	// PropagationTimeout < 0 disables waiting; 0 means ~120s.
	LookupTXT           func(ctx context.Context, name string) ([]string, error)
	PropagationTimeout  time.Duration
	PropagationInterval time.Duration
}

func (c *AcmeClient) directoryURL() string {
	if c.DirectoryURL != "" {
		return c.DirectoryURL
	}
	return DefaultAcmeDirectoryURL
}

func (c *AcmeClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *AcmeClient) pollInterval() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return 2 * time.Second
}

func (c *AcmeClient) pollTimeout() time.Duration {
	if c.PollTimeout > 0 {
		return c.PollTimeout
	}
	return 180 * time.Second
}

// ---- keys ----

func generateECKeyPEM() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

func parseECKeyPEM(pemStr string) (*ecdsa.PrivateKey, error) {
	signer, err := parsePrivateKey([]byte(pemStr))
	if err != nil {
		return nil, err
	}
	key, ok := signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("acme account key must be ECDSA")
	}
	return key, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwkXY(pub *ecdsa.PublicKey) (x, y []byte) {
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 {
		return make([]byte, 32), make([]byte, 32)
	}
	return raw[1:33], raw[33:65]
}

func jwkThumbprint(pub *ecdsa.PublicKey) string {
	x, y := jwkXY(pub)
	// RFC 7638 required members in lexicographic order.
	raw := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, b64url(x), b64url(y))
	sum := sha256.Sum256([]byte(raw))
	return b64url(sum[:])
}

// DNS01Digest is base64url(sha256(token + "." + thumbprint)).
func DNS01Digest(token string, pub *ecdsa.PublicKey) string {
	sum := sha256.Sum256([]byte(token + "." + jwkThumbprint(pub)))
	return b64url(sum[:])
}

// ---- ACME session ----

type acmeSession struct {
	client     *AcmeClient
	accountKey *ecdsa.PrivateKey
	accountURL string
	nonce      string
	directory  map[string]string
}

func (c *AcmeClient) newSession(accountKey *ecdsa.PrivateKey, directoryURL string) (*acmeSession, error) {
	s := &acmeSession{client: c, accountKey: accountKey}
	dirURL := directoryURL
	if dirURL == "" {
		dirURL = c.directoryURL()
	}
	req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, dirURL, nil)
	if reqErr != nil {
		return nil, fmt.Errorf("acme directory request failed: %w", reqErr)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("acme directory request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("acme directory request failed (HTTP %d)", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, &s.directory); err != nil {
		return nil, fmt.Errorf("acme directory response is damaged")
	}
	s.nonce = resp.Header.Get("Replay-Nonce")
	if s.nonce == "" {
		if err := s.fetchNonce(context.Background()); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *acmeSession) fetchNonce(ctx context.Context) error {
	url := s.directory["newNonce"]
	if url == "" {
		return fmt.Errorf("acme directory has no newNonce endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("acme nonce request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	s.nonce = resp.Header.Get("Replay-Nonce")
	if s.nonce == "" {
		return fmt.Errorf("acme server returned no nonce")
	}
	return nil
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *acmeProblem) Error() string {
	if p.Detail != "" {
		detail := p.Detail
		if len(detail) > 300 {
			detail = detail[:300]
		}
		return fmt.Sprintf("acme error: %s", detail)
	}
	return fmt.Sprintf("acme error: %s", p.Type)
}

// post sends a JWS-signed ACME request. payload nil = POST-as-GET.
// useJWK embeds the public key (newAccount); otherwise kid=accountURL.
func (s *acmeSession) post(ctx context.Context, url string, payload any, useJWK bool) (int, http.Header, []byte, error) {
	for attempt := 0; attempt < 3; attempt++ {
		if s.nonce == "" {
			if err := s.fetchNonce(ctx); err != nil {
				return 0, nil, nil, err
			}
		}
		body, err := s.sign(url, payload, useJWK)
		if err != nil {
			return 0, nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := s.client.httpClient().Do(req)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("acme request failed: %w", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		s.nonce = resp.Header.Get("Replay-Nonce")
		if resp.StatusCode >= 400 {
			var prob acmeProblem
			if json.Unmarshal(raw, &prob) == nil && strings.Contains(prob.Type, "badNonce") && attempt < 2 {
				continue
			}
		}
		return resp.StatusCode, resp.Header, raw, nil
	}
	return 0, nil, nil, fmt.Errorf("acme request failed: repeated bad nonce")
}

func (s *acmeSession) sign(url string, payload any, useJWK bool) ([]byte, error) {
	protected := map[string]any{
		"alg":   "ES256",
		"nonce": s.nonce,
		"url":   url,
	}
	if useJWK {
		pub := &s.accountKey.PublicKey
		x, y := jwkXY(pub)
		protected["jwk"] = map[string]any{
			"kty": "EC", "crv": "P-256",
			"x": b64url(x),
			"y": b64url(y),
		}
	} else {
		protected["kid"] = s.accountURL
	}
	protectedRaw, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	payloadB64 := ""
	if payload != nil {
		payloadRaw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		payloadB64 = b64url(payloadRaw)
	}
	signingInput := b64url(protectedRaw) + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))
	r, ss, err := ecdsa.Sign(rand.Reader, s.accountKey, digest[:])
	if err != nil {
		return nil, err
	}
	sig := append(r.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...)
	return json.Marshal(map[string]any{
		"protected": b64url(protectedRaw),
		"payload":   payloadB64,
		"signature": b64url(sig),
	})
}

func acmeCheck(status int, raw []byte, okStatuses ...int) error {
	for _, ok := range okStatuses {
		if status == ok {
			return nil
		}
	}
	var prob acmeProblem
	if json.Unmarshal(raw, &prob) == nil && (prob.Type != "" || prob.Detail != "") {
		return &prob
	}
	return fmt.Errorf("acme request failed (HTTP %d)", status)
}

type acmeOrder struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
	Error          *struct {
		Detail string `json:"detail"`
	} `json:"error,omitempty"`
}

type acmeAuthz struct {
	Status     string `json:"status"`
	Identifier struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifier"`
	Wildcard   bool `json:"wildcard"`
	Challenges []struct {
		Type   string `json:"type"`
		URL    string `json:"url"`
		Token  string `json:"token"`
		Status string `json:"status"`
	} `json:"challenges"`
}

// Start creates/reuses the account (accountKeyPEM may be empty to
// generate one), places an order for domain (+ *.domain if wildcard)
// and returns pending state with the TXT records to publish.
func (c *AcmeClient) Start(ctx context.Context, domain, email string, wildcard bool, accountKeyPEM string) (*PendingOrder, error) {
	domain = NormalizeDomain(domain)
	if err := ValidateDomain(domain); err != nil {
		return nil, err
	}
	email = strings.TrimSpace(email)
	if email != "" && !strings.Contains(email, "@") {
		return nil, fmt.Errorf("email is not valid")
	}
	var accountKey *ecdsa.PrivateKey
	var err error
	if strings.TrimSpace(accountKeyPEM) != "" {
		accountKey, err = parseECKeyPEM(accountKeyPEM)
		if err != nil {
			return nil, err
		}
	} else {
		accountKey, accountKeyPEM, err = generateECKeyPEM()
		if err != nil {
			return nil, err
		}
	}
	sess, err := c.newSession(accountKey, "")
	if err != nil {
		return nil, err
	}
	// newAccount (returns existing account for a known key).
	acctPayload := map[string]any{"termsOfServiceAgreed": true}
	if email != "" {
		acctPayload["contact"] = []string{"mailto:" + email}
	}
	status, header, raw, err := sess.post(ctx, sess.directory["newAccount"], acctPayload, true)
	if err != nil {
		return nil, err
	}
	if err := acmeCheck(status, raw, http.StatusCreated, http.StatusOK); err != nil {
		return nil, err
	}
	sess.accountURL = header.Get("Location")
	if sess.accountURL == "" {
		return nil, fmt.Errorf("acme account response missing Location")
	}
	identifiers := []map[string]any{{"type": "dns", "value": domain}}
	if wildcard {
		identifiers = append(identifiers, map[string]any{"type": "dns", "value": "*." + domain})
	}
	status, header, raw, err = sess.post(ctx, sess.directory["newOrder"],
		map[string]any{"identifiers": identifiers}, false)
	if err != nil {
		return nil, err
	}
	if err := acmeCheck(status, raw, http.StatusCreated); err != nil {
		return nil, err
	}
	var order acmeOrder
	if json.Unmarshal(raw, &order) != nil {
		return nil, fmt.Errorf("acme order response is damaged")
	}
	_, certKeyPEM, err := generateECKeyPEM()
	if err != nil {
		return nil, err
	}
	pending := &PendingOrder{
		AccountKeyPEM: accountKeyPEM,
		CertKeyPEM:    certKeyPEM,
		AccountURL:    sess.accountURL,
		OrderURL:      header.Get("Location"),
		FinalizeURL:   order.Finalize,
		Domain:        domain,
		Wildcard:      wildcard,
		Email:         email,
		DirectoryURL:  c.directoryURL(),
		CreatedAt:     time.Now().Unix(),
	}
	for _, authzURL := range order.Authorizations {
		authz, err := sess.fetchAuthz(ctx, authzURL)
		if err != nil {
			return nil, err
		}
		found := false
		for _, ch := range authz.Challenges {
			if ch.Type != "dns-01" {
				continue
			}
			found = true
			pending.AuthzURLs = append(pending.AuthzURLs, authzURL)
			pending.ChallengeURLs = append(pending.ChallengeURLs, ch.URL)
			pending.TxtRecords = append(pending.TxtRecords, TxtRecord{
				Name:  ChallengeTXTName(authz.Identifier.Value),
				Value: DNS01Digest(ch.Token, &accountKey.PublicKey),
			})
		}
		if !found {
			return nil, fmt.Errorf("acme authorization for %s has no dns-01 challenge", authz.Identifier.Value)
		}
	}
	if len(pending.TxtRecords) == 0 {
		return nil, fmt.Errorf("acme order returned no authorizations")
	}
	return pending, nil
}

func (s *acmeSession) fetchAuthz(ctx context.Context, url string) (*acmeAuthz, error) {
	status, _, raw, err := s.post(ctx, url, nil, false)
	if err != nil {
		return nil, err
	}
	if err := acmeCheck(status, raw, http.StatusOK); err != nil {
		return nil, err
	}
	var authz acmeAuthz
	if json.Unmarshal(raw, &authz) != nil {
		return nil, fmt.Errorf("acme authorization response is damaged")
	}
	return &authz, nil
}

func (s *acmeSession) fetchOrder(ctx context.Context, url string) (*acmeOrder, error) {
	status, _, raw, err := s.post(ctx, url, nil, false)
	if err != nil {
		return nil, err
	}
	if err := acmeCheck(status, raw, http.StatusOK); err != nil {
		return nil, err
	}
	var order acmeOrder
	if json.Unmarshal(raw, &order) != nil {
		return nil, fmt.Errorf("acme order response is damaged")
	}
	return &order, nil
}

// Complete triggers the dns-01 challenges (TXT must already be
// published), polls authorizations, finalizes with a CSR and
// downloads the certificate chain PEM + cert key PEM.
func (c *AcmeClient) Complete(ctx context.Context, pending *PendingOrder) (certPEM, keyPEM []byte, err error) {
	if pending == nil || pending.AccountKeyPEM == "" || pending.OrderURL == "" {
		return nil, nil, fmt.Errorf("no pending acme order; start issuance again")
	}
	accountKey, err := parseECKeyPEM(pending.AccountKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	sess, err := c.newSession(accountKey, pending.DirectoryURL)
	if err != nil {
		return nil, nil, err
	}
	sess.accountURL = pending.AccountURL
	deadline := time.Now().Add(c.pollTimeout())

	// Trigger challenges whose authz is not already valid.
	for i, authzURL := range pending.AuthzURLs {
		authz, err := sess.fetchAuthz(ctx, authzURL)
		if err != nil {
			return nil, nil, err
		}
		if authz.Status == "valid" {
			continue
		}
		if authz.Status == "invalid" || authz.Status == "revoked" || authz.Status == "deactivated" {
			return nil, nil, fmt.Errorf("acme authorization for %s is %s; check the TXT record and start again",
				authz.Identifier.Value, authz.Status)
		}
		if i < len(pending.ChallengeURLs) {
			status, _, raw, err := sess.post(ctx, pending.ChallengeURLs[i], map[string]any{}, false)
			if err != nil {
				return nil, nil, err
			}
			if err := acmeCheck(status, raw, http.StatusOK); err != nil {
				return nil, nil, err
			}
		}
	}
	// Poll authorizations.
	for _, authzURL := range pending.AuthzURLs {
		for {
			authz, err := sess.fetchAuthz(ctx, authzURL)
			if err != nil {
				return nil, nil, err
			}
			if authz.Status == "valid" {
				break
			}
			if authz.Status != "pending" && authz.Status != "processing" {
				return nil, nil, fmt.Errorf("acme authorization for %s is %s; check the TXT record and start again",
					authz.Identifier.Value, authz.Status)
			}
			if time.Now().After(deadline) {
				return nil, nil, fmt.Errorf("timed out waiting for acme validation of %s; check the TXT record", authz.Identifier.Value)
			}
			if err := sleepCtx(ctx, c.pollInterval()); err != nil {
				return nil, nil, err
			}
		}
	}
	// Finalize unless the order is already valid.
	order, err := sess.fetchOrder(ctx, pending.OrderURL)
	if err != nil {
		return nil, nil, err
	}
	if order.Status != "valid" {
		certKey, err := parseECKeyPEM(pending.CertKeyPEM)
		if err != nil {
			return nil, nil, err
		}
		names := []string{pending.Domain}
		if pending.Wildcard {
			names = append(names, "*."+pending.Domain)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: pending.Domain},
			DNSNames: names,
		}, certKey)
		if err != nil {
			return nil, nil, err
		}
		finalizeURL := pending.FinalizeURL
		if order.Finalize != "" {
			finalizeURL = order.Finalize
		}
		status, _, raw, err := sess.post(ctx, finalizeURL,
			map[string]any{"csr": b64url(csrDER)}, false)
		if err != nil {
			return nil, nil, err
		}
		if err := acmeCheck(status, raw, http.StatusOK); err != nil {
			return nil, nil, err
		}
		for {
			order, err = sess.fetchOrder(ctx, pending.OrderURL)
			if err != nil {
				return nil, nil, err
			}
			if order.Status == "valid" {
				break
			}
			if order.Status == "invalid" {
				detail := ""
				if order.Error != nil {
					detail = ": " + order.Error.Detail
				}
				return nil, nil, fmt.Errorf("acme order became invalid%s", detail)
			}
			if time.Now().After(deadline) {
				return nil, nil, fmt.Errorf("timed out waiting for acme order to complete")
			}
			if err := sleepCtx(ctx, c.pollInterval()); err != nil {
				return nil, nil, err
			}
		}
	}
	if order.Certificate == "" {
		return nil, nil, fmt.Errorf("acme order valid but no certificate URL returned")
	}
	status, _, raw, err := sess.post(ctx, order.Certificate, nil, false)
	if err != nil {
		return nil, nil, err
	}
	if err := acmeCheck(status, raw, http.StatusOK); err != nil {
		return nil, nil, err
	}
	if !strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		return nil, nil, fmt.Errorf("acme certificate download is damaged")
	}
	return raw, []byte(pending.CertKeyPEM), nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// WaitTXTPropagation polls DNS until every record value is visible
// under its name, or timeout. Best-effort: callers may proceed on
// timeout (local resolver may lag the CA's view).
func (c *AcmeClient) WaitTXTPropagation(ctx context.Context, records []TxtRecord) error {
	timeout := c.PropagationTimeout
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	if timeout < 0 {
		return nil
	}
	interval := c.PropagationInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	lookup := c.LookupTXT
	if lookup == nil {
		lookup = func(ctx context.Context, name string) ([]string, error) {
			return net.DefaultResolver.LookupTXT(ctx, name)
		}
	}
	// Group values by name (apex+wildcard share one name).
	want := map[string][]string{}
	for _, rec := range records {
		want[rec.Name] = append(want[rec.Name], rec.Value)
	}
	deadline := time.Now().Add(timeout)
	for {
		allVisible := true
		for name, values := range want {
			got, err := lookup(ctx, name)
			if err != nil {
				allVisible = false
				continue
			}
			seen := map[string]bool{}
			for _, v := range got {
				seen[strings.TrimSpace(v)] = true
			}
			for _, v := range values {
				if !seen[v] {
					allVisible = false
				}
			}
		}
		if allVisible {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("txt records not visible in DNS yet after %s", timeout)
		}
		if err := sleepCtx(ctx, interval); err != nil {
			return err
		}
	}
}

// IssueWithProvider runs the full automated flow: start order,
// present TXT via provider, wait propagation (best-effort), complete,
// and always clean up TXT records.
func (c *AcmeClient) IssueWithProvider(ctx context.Context, domain, email string, wildcard bool, accountKeyPEM string, provider DNSProvider) (certPEM, keyPEM []byte, pending *PendingOrder, err error) {
	pending, err = c.Start(ctx, domain, email, wildcard, accountKeyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	type presented struct {
		rec TxtRecord
		id  string
	}
	var done []presented
	cleanup := func() {
		for _, p := range done {
			// Best-effort cleanup with a fresh short context.
			cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = provider.Cleanup(cctx, p.rec, p.id)
			cancel()
		}
	}
	for _, rec := range pending.TxtRecords {
		id, perr := provider.Present(ctx, rec)
		if perr != nil {
			cleanup()
			return nil, nil, pending, perr
		}
		done = append(done, presented{rec, id})
	}
	defer cleanup()
	// Best-effort propagation wait; proceed even if local DNS lags.
	_ = c.WaitTXTPropagation(ctx, pending.TxtRecords)
	certPEM, keyPEM, err = c.Complete(ctx, pending)
	if err != nil {
		return nil, nil, pending, err
	}
	return certPEM, keyPEM, pending, nil
}
