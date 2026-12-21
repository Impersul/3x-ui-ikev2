// Package nipo integrates NipoVPN (GPL-3.0, separate unmodified
// upstream binary) as a sidecar: a foreign exit runs
// `nipovpn server`, an Iran entry runs `nipovpn agent` exposing a
// localhost mixed/SOCKS5/HTTP proxy plus an optional fixed TCP
// forward. The upstream dashboard is never installed or exposed;
// the panel writes configs and systemd units only.
package nipo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Version = "3.2.0"
	Binary  = "/usr/local/bin/nipovpn"

	RoleExit  = "exit"  // foreign server: nipovpn server
	RoleEntry = "entry" // Iran server: nipovpn agent

	DefaultServerPort    = 8448
	DefaultSocksPort     = 10809
	DefaultForwardListen = 2099
	DefaultForwardTarget = "127.0.0.1:2095"
	DefaultPCPort        = 8080

	DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
)

// DefaultFakeUrls are decoy Host/SNI names picked at random by the
// agent. Editable per profile; they are not contacted directly.
var DefaultFakeUrls = []string{
	"google.com", "cloudflare.com", "www.microsoft.com", "www.apple.com",
}

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	userRe     = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)
	endpointRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/_-]{0,63}$`)
	limitRe    = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(B|KB|MB|GB|TB|KiB|MiB|GiB|TiB)$`)
	methodsOK  = map[string]bool{
		"GET": true, "POST": true, "PUT": true, "DELETE": true,
		"PATCH": true, "HEAD": true, "OPTIONS": true,
	}
)

// User is one exit-side account. Its token lives in Secret, never
// in the spec, so list views cannot leak it.
type User struct {
	Name    string `json:"name"`
	Limit   string `json:"limit,omitempty"` // monthly, e.g. 2GB; empty = unlimited
	Enabled *bool  `json:"enabled,omitempty"`
}

func (u User) IsEnabled() bool { return u.Enabled == nil || *u.Enabled }

// Spec is the panel-side NipoVPN profile. Pointer booleans keep
// "unset" distinct from an explicit false so safe defaults (AES on,
// TLS on, connection reuse on) apply to old/partial payloads.
type Spec struct {
	Name            string   `json:"name"`
	Role            string   `json:"role"`
	PeerHost        string   `json:"peerHost,omitempty"` // exit: own public IPv4/host; entry: foreign server IPv4/host
	ServerPort      int      `json:"serverPort,omitempty"`
	SocksPort       int      `json:"socksPort,omitempty"` // entry localhost proxy port
	ForwardListen   int      `json:"forwardListen,omitempty"`
	ForwardTarget   string   `json:"forwardTarget,omitempty"`
	Protocol        string   `json:"protocol,omitempty"` // mixed|socks5|http (agent local proxy)
	Traffic         string   `json:"traffic,omitempty"`  // both|tcp|udp
	AesEnable       *bool    `json:"aesEnable,omitempty"`
	TlsEnable       *bool    `json:"tlsEnable,omitempty"`
	TunnelEnable    bool     `json:"tunnelEnable,omitempty"` // false = polling (best disguise)
	ConnectionReuse *bool    `json:"connectionReuse,omitempty"`
	FakeUrls        []string `json:"fakeUrls,omitempty"`
	Methods         []string `json:"methods,omitempty"`
	EndPoints       []string `json:"endPoints,omitempty"`
	UserAgent       string   `json:"userAgent,omitempty"`
	HttpVersion     string   `json:"httpVersion,omitempty"`
	PullTimeout     int      `json:"pullTimeout,omitempty"` // ms
	Timeout         int      `json:"timeout,omitempty"`     // seconds
	Threads         int      `json:"threads,omitempty"`
	Users           []User   `json:"users,omitempty"` // exit only
	UsageResetDay   int      `json:"usageResetDay,omitempty"`
	TlsCertFile     string   `json:"tlsCertFile,omitempty"` // exit optional; empty = panel self-signed
	TlsKeyFile      string   `json:"tlsKeyFile,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func (s *Spec) Aes() bool   { return s.AesEnable == nil || *s.AesEnable }
func (s *Spec) Tls() bool   { return s.TlsEnable == nil || *s.TlsEnable }
func (s *Spec) Reuse() bool { return s.ConnectionReuse == nil || *s.ConnectionReuse }

// Defaults fills safe defaults: AES on, TLS on, polling mode.
func (s *Spec) Defaults() {
	if s.ServerPort == 0 {
		s.ServerPort = DefaultServerPort
	}
	if s.SocksPort == 0 {
		s.SocksPort = DefaultSocksPort
	}
	if s.ForwardListen == 0 {
		s.ForwardListen = DefaultForwardListen
	}
	if s.ForwardTarget == "" {
		s.ForwardTarget = DefaultForwardTarget
	}
	if s.Protocol == "" {
		s.Protocol = "mixed"
	}
	if s.Traffic == "" {
		s.Traffic = "both"
	}
	if s.AesEnable == nil {
		s.AesEnable = boolPtr(true)
	}
	if s.TlsEnable == nil {
		s.TlsEnable = boolPtr(true)
	}
	if s.ConnectionReuse == nil {
		s.ConnectionReuse = boolPtr(true)
	}
	if s.TunnelEnable {
		// Upstream: direct tunnel and connection reuse cannot both be on.
		s.ConnectionReuse = boolPtr(false)
	}
	if len(s.FakeUrls) == 0 {
		s.FakeUrls = append([]string{}, DefaultFakeUrls...)
	}
	if len(s.Methods) == 0 {
		s.Methods = []string{"GET", "POST", "PUT", "DELETE"}
	}
	if len(s.EndPoints) == 0 {
		s.EndPoints = []string{"api", "login", "user", "update"}
	}
	if s.UserAgent == "" {
		s.UserAgent = DefaultUserAgent
	}
	if s.HttpVersion == "" {
		s.HttpVersion = "1.1"
	}
	if s.PullTimeout == 0 {
		s.PullTimeout = 1
	}
	if s.Timeout == 0 {
		s.Timeout = 10
	}
	if s.Threads == 0 {
		s.Threads = 2
	}
	if s.UsageResetDay == 0 {
		s.UsageResetDay = 1
	}
	if s.Role == RoleExit && len(s.Users) == 0 {
		s.Users = []User{{Name: "user1"}}
	}
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func (s *Spec) Validate() error {
	s.Name = strings.TrimSpace(strings.ToLower(s.Name))
	s.PeerHost = strings.TrimSpace(s.PeerHost)
	s.ForwardTarget = strings.TrimSpace(s.ForwardTarget)
	s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
	s.Traffic = strings.ToLower(strings.TrimSpace(s.Traffic))
	s.Defaults()
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("name must be lowercase letters, digits and dashes (max 32)")
	}
	if s.Role != RoleExit && s.Role != RoleEntry {
		return fmt.Errorf("role must be exit (foreign) or entry (Iran)")
	}
	if s.PeerHost == "" {
		if s.Role == RoleExit {
			return fmt.Errorf("peerHost is required on the exit: this server public IPv4 or hostname (agents dial it directly)")
		}
		return fmt.Errorf("peerHost is required on the entry: foreign server IPv4 or hostname")
	}
	if strings.ContainsAny(s.PeerHost, "/: \t") || !hostRe.MatchString(s.PeerHost) {
		return fmt.Errorf("peerHost must be a bare IPv4 or hostname, no scheme or port")
	}
	if ip := net.ParseIP(s.PeerHost); ip != nil && ip.To4() == nil {
		return fmt.Errorf("peerHost must be IPv4: NipoVPN agent.serverIp does not accept IPv6")
	}
	if !validPort(s.ServerPort) || !validPort(s.SocksPort) {
		return fmt.Errorf("ports must be 1-65535")
	}
	switch s.Protocol {
	case "mixed", "socks5", "http":
	default:
		return fmt.Errorf("protocol must be mixed, socks5 or http")
	}
	switch s.Traffic {
	case "both", "tcp", "udp":
	default:
		return fmt.Errorf("traffic must be both, tcp or udp")
	}
	if s.Protocol == "http" && s.Traffic == "udp" {
		return fmt.Errorf("traffic udp needs protocol socks5 or mixed (HTTP proxy carries only TCP)")
	}
	if !s.Aes() && !s.Tls() {
		return fmt.Errorf("keep at least one of AES and TLS on: with both off traffic is only obfuscated, not encrypted")
	}
	if len(s.FakeUrls) == 0 || len(s.FakeUrls) > 16 {
		return fmt.Errorf("fakeUrls must be 1-16 hostnames")
	}
	for i, f := range s.FakeUrls {
		f = strings.TrimSpace(strings.ToLower(f))
		s.FakeUrls[i] = f
		if !hostRe.MatchString(f) || !strings.Contains(f, ".") {
			return fmt.Errorf("fakeUrls entry %q must be a hostname like example.com", f)
		}
	}
	if len(s.Methods) == 0 || len(s.Methods) > 7 {
		return fmt.Errorf("methods must be 1-7 HTTP methods")
	}
	for i, m := range s.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		s.Methods[i] = m
		if !methodsOK[m] {
			return fmt.Errorf("unsupported method %q", m)
		}
	}
	if len(s.EndPoints) == 0 || len(s.EndPoints) > 16 {
		return fmt.Errorf("endPoints must be 1-16 paths")
	}
	for i, e := range s.EndPoints {
		e = strings.Trim(strings.TrimSpace(e), "/")
		s.EndPoints[i] = e
		if !endpointRe.MatchString(e) {
			return fmt.Errorf("endPoints entry %q must be a simple path like api or login", e)
		}
	}
	if len(s.UserAgent) > 256 || strings.ContainsAny(s.UserAgent, "\"\n\r") {
		return fmt.Errorf("userAgent is too long or contains quotes/newlines")
	}
	if s.HttpVersion != "1.0" && s.HttpVersion != "1.1" {
		return fmt.Errorf("httpVersion must be 1.0 or 1.1")
	}
	if s.PullTimeout < 1 || s.PullTimeout > 10000 {
		return fmt.Errorf("pullTimeout must be 1-10000 ms")
	}
	if s.Timeout < 1 || s.Timeout > 3600 {
		return fmt.Errorf("timeout must be 1-3600 seconds")
	}
	if s.Threads < 1 || s.Threads > 64 {
		return fmt.Errorf("threads must be 1-64")
	}
	if s.UsageResetDay < 1 || s.UsageResetDay > 28 {
		return fmt.Errorf("usageResetDay must be 1-28")
	}
	if (s.TlsCertFile == "") != (s.TlsKeyFile == "") {
		return fmt.Errorf("tlsCertFile and tlsKeyFile must be set together (or both empty for panel self-signed)")
	}
	for _, p := range []string{s.TlsCertFile, s.TlsKeyFile} {
		if p != "" && (!strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\"\n\r")) {
			return fmt.Errorf("TLS cert/key paths must be absolute paths")
		}
	}
	if s.Role == RoleEntry {
		s.Users = nil
		if s.ForwardListen > 0 {
			if !validPort(s.ForwardListen) {
				return fmt.Errorf("forwardListen must be 1-65535")
			}
			if s.ForwardListen == s.SocksPort {
				return fmt.Errorf("forwardListen cannot equal the local proxy port")
			}
			host, port, err := net.SplitHostPort(s.ForwardTarget)
			if err != nil || host == "" {
				return fmt.Errorf("forwardTarget must be host:port, e.g. 127.0.0.1:2095")
			}
			if p, err := strconv.Atoi(port); err != nil || !validPort(p) {
				return fmt.Errorf("forwardTarget port must be 1-65535")
			}
		}
		return nil
	}
	// exit users
	if len(s.Users) == 0 || len(s.Users) > 64 {
		return fmt.Errorf("users must be 1-64 on the exit")
	}
	seen := map[string]bool{}
	enabled := 0
	for i := range s.Users {
		u := &s.Users[i]
		u.Name = strings.TrimSpace(u.Name)
		u.Limit = strings.TrimSpace(u.Limit)
		if !userRe.MatchString(u.Name) {
			return fmt.Errorf("user name %q must be 1-64 characters of A-Z a-z 0-9 . _ - @", u.Name)
		}
		if seen[u.Name] {
			return fmt.Errorf("user name %q used twice", u.Name)
		}
		seen[u.Name] = true
		if u.Limit != "" && !limitRe.MatchString(u.Limit) {
			return fmt.Errorf("limit for user %s must be a size with unit, e.g. 2GB, 500MB or 1.5GiB", u.Name)
		}
		if u.IsEnabled() {
			enabled++
		}
	}
	if enabled == 0 {
		return fmt.Errorf("at least one user must be enabled on the exit")
	}
	return nil
}

// ListenPorts returns local TCP ports this profile binds for
// cross-profile conflict checking. Target ports are not listens.
func (s *Spec) ListenPorts() [][3]string {
	var out [][3]string
	add := func(port int, label string) {
		if port > 0 {
			out = append(out, [3]string{"tcp", strconv.Itoa(port), label})
		}
	}
	if s.Role == RoleExit {
		add(s.ServerPort, "nipo server")
	} else {
		add(s.SocksPort, "nipo agent proxy")
		add(s.ForwardListen, "nipo forward")
	}
	return out
}

// Secret is stored in the DB row, never in list views. Entry uses
// Token; exit uses one token per user name.
type Secret struct {
	Token      string            `json:"token,omitempty"`
	UserTokens map[string]string `json:"userTokens,omitempty"`
}

// GenerateToken returns a fresh 64-char hex token (>= 32 bytes).
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validToken(t string) bool {
	return len(strings.TrimSpace(t)) >= 32 && !strings.ContainsAny(t, "\"\n\r \t")
}

// EnsureTokens fills missing tokens for the spec's role/users and
// validates the ones present. Existing tokens are kept so editing
// a profile never silently rotates credentials.
func (sec *Secret) EnsureTokens(spec *Spec) error {
	if sec.UserTokens == nil {
		sec.UserTokens = map[string]string{}
	}
	if spec.Role == RoleEntry {
		if sec.Token == "" {
			tok, err := GenerateToken()
			if err != nil {
				return err
			}
			sec.Token = tok
		}
		if !validToken(sec.Token) {
			return fmt.Errorf("token must be at least 32 characters with no spaces or quotes")
		}
		return nil
	}
	seen := map[string]string{}
	for _, u := range spec.Users {
		tok := strings.TrimSpace(sec.UserTokens[u.Name])
		if tok == "" {
			gen, err := GenerateToken()
			if err != nil {
				return err
			}
			tok = gen
		}
		if !validToken(tok) {
			return fmt.Errorf("token for user %s must be at least 32 characters with no spaces or quotes", u.Name)
		}
		if other, dup := seen[tok]; dup {
			return fmt.Errorf("users %s and %s have the same token", other, u.Name)
		}
		seen[tok] = u.Name
		sec.UserTokens[u.Name] = tok
	}
	// Drop tokens of removed users.
	for name := range sec.UserTokens {
		if _, ok := seen[sec.UserTokens[name]]; !ok {
			delete(sec.UserTokens, name)
		}
	}
	return nil
}

// TokenFor returns the token of the named exit user, or the first
// enabled user when name is empty.
func (sec *Secret) TokenFor(spec *Spec, user string) (string, string, error) {
	if spec.Role == RoleEntry {
		if sec.Token == "" {
			return "", "", fmt.Errorf("entry token missing")
		}
		return "user1", sec.Token, nil
	}
	for _, u := range spec.Users {
		if user != "" && u.Name != user {
			continue
		}
		if user == "" && !u.IsEnabled() {
			continue
		}
		tok := sec.UserTokens[u.Name]
		if tok == "" {
			return "", "", fmt.Errorf("token for user %s missing", u.Name)
		}
		return u.Name, tok, nil
	}
	if user != "" {
		return "", "", fmt.Errorf("user %q not found on this exit profile", user)
	}
	return "", "", fmt.Errorf("no enabled user on this exit profile")
}

// lookupIPv4 is injectable for tests (some resolvers wildcard).
var lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// ResolveIPv4 turns peerHost into the IPv4 agent.serverIp needs.
// A hostname is resolved here, on the panel server, at apply/export
// time; the clear error names the fix instead of failing upstream.
func ResolveIPv4(ctx context.Context, host string) (string, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), nil
		}
		return "", fmt.Errorf("peerHost %s is IPv6; NipoVPN agent.serverIp must be IPv4", host)
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := lookupIPv4(rctx, host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("peerHost %q did not resolve to an IPv4 address (NipoVPN agent.serverIp is IPv4 only); enter the foreign server public IPv4 directly", host)
	}
	return ips[0].To4().String(), nil
}
