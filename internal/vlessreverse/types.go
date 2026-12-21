// Package vlessreverse provisions Xray VLESS reverse-proxy tunnels
// ("VLESS Reverse 3x-ui") through panel inbounds/routing/outbounds.
// Entry (Iran, portal) owns revers+user inbounds and a routing rule;
// Exit (foreign, bridge) owns a VLESS outbound with reverseTag.
// No sidecar: Xray built-in.
package vlessreverse

import (
	"crypto/rand"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

const (
	RoleEntry = "entry" // Iran portal
	RoleExit  = "exit"  // foreign bridge

	DefaultReversePort = 8443
	DefaultUserPort    = 443
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidProfileName reports whether name is a safe profile/managed-dir name.
func ValidProfileName(name string) bool { return nameRe.MatchString(name) }

// Spec is the panel-visible profile definition (no secrets).
type Spec struct {
	Name        string `json:"name"`
	Role        string `json:"role"` // entry|exit
	ReversePort int    `json:"reversePort"`
	UserPort    int    `json:"userPort"`
	Transport   string `json:"transport"` // tcp|ws|xhttp (reverse leg + user leg)
	// EntryHost is Iran public IP/domain the exit dials (reverse leg).
	EntryHost string `json:"entryHost"`
	// ReverseAddress optionally overrides dial address for reverse leg
	// (CDN edge domain); SNI/Host stay ReverseSNI.
	ReverseAddress string `json:"reverseAddress,omitempty"`
	ReverseSNI     string `json:"reverseSni,omitempty"`
	// UserAddress is client-facing address (Arvan edge/domain or Iran host).
	UserAddress string `json:"userAddress,omitempty"`
	UserSNI     string `json:"userSni,omitempty"`
	UserHost    string `json:"userHost,omitempty"`
	Path        string `json:"path,omitempty"` // ws/xhttp path
	// TLS cert files on entry server for both inbounds.
	CertFile string `json:"certFile,omitempty"`
	KeyFile  string `json:"keyFile,omitempty"`
	// SSL acquisition metadata (entry only). SslMethod:
	// existing|arvan|manual|import|paste. Tokens/state never live
	// here; encrypted blobs are in Secret / managed-dir files.
	SslDomain  string `json:"sslDomain,omitempty"`
	SslMethod  string `json:"sslMethod,omitempty"`
	SslEmail   string `json:"sslEmail,omitempty"`
	CertExpiry int64  `json:"certExpiry,omitempty"` // unix seconds
	CertIssuer string `json:"certIssuer,omitempty"`
	// ReverseTag is Xray reverse tag (default "test"-style per profile).
	ReverseTag string `json:"reverseTag"`
	// Provisioned inbound IDs on entry (ownership record).
	ReverseInboundID int `json:"reverseInboundId,omitempty"`
	UserInboundID    int `json:"userInboundId,omitempty"`
}

// Secret holds UUIDs; never returned by list APIs or logged.
// ArvanTokenEnc/AcmeStateEnc are AES-256-GCM blobs (base64) keyed by
// the vlessreverse-ssl.key file; managed-dir files are the source of
// truth, these are an optional mirror. Never returned or logged, and
// stripped from pairing codes.
type Secret struct {
	ReverseUUID   string `json:"reverseUuid"`
	UserUUID      string `json:"userUuid"`
	ArvanTokenEnc string `json:"arvanTokenEnc,omitempty"`
	AcmeStateEnc  string `json:"acmeStateEnc,omitempty"`
}

func NewSecret() (*Secret, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Secret{ReverseUUID: uuid.NewString(), UserUUID: uuid.NewString()}, nil
}

// Tags are deterministic ownership markers.
func (s *Spec) ReverseInboundTag() string { return "vlessrev-" + s.Name + "-revers" }
func (s *Spec) UserInboundTag() string    { return "vlessrev-" + s.Name + "-user" }
func (s *Spec) OutboundTag() string       { return "vlessrev-" + s.Name + "-out" }
func (s *Spec) ReverseClientEmail() string {
	return "vlessrev-" + s.Name + "-revers@reverse.local"
}
func (s *Spec) UserClientEmail() string { return "vlessrev-" + s.Name + "-user@reverse.local" }

func (s *Spec) Defaults() {
	if s.Name == "" {
		s.Name = "vless-rev"
	}
	if s.Role == "" {
		s.Role = RoleEntry
	}
	if s.ReversePort == 0 {
		s.ReversePort = DefaultReversePort
	}
	if s.UserPort == 0 {
		s.UserPort = DefaultUserPort
	}
	if s.Transport == "" {
		s.Transport = "tcp"
	}
	if s.Path == "" {
		s.Path = "/"
	}
	if s.ReverseTag == "" {
		s.ReverseTag = "vlessrev-" + s.Name
	}
	if s.ReverseSNI == "" {
		s.ReverseSNI = s.EntryHost
	}
	if s.UserSNI == "" {
		s.UserSNI = s.EntryHost
	}
	if s.UserHost == "" {
		s.UserHost = s.UserSNI
	}
	if s.UserAddress == "" {
		s.UserAddress = s.EntryHost
	}
	if s.ReverseAddress == "" {
		s.ReverseAddress = s.EntryHost
	}
}

func (s *Spec) Validate() error {
	s.Defaults()
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("name must be lowercase letters, digits, dashes (max 32)")
	}
	if s.Role != RoleEntry && s.Role != RoleExit {
		return fmt.Errorf("role must be entry or exit")
	}
	for _, p := range []struct {
		label string
		port  int
	}{{"reversePort", s.ReversePort}, {"userPort", s.UserPort}} {
		if p.port < 1 || p.port > 65535 {
			return fmt.Errorf("%s must be 1-65535", p.label)
		}
	}
	if s.ReversePort == s.UserPort {
		return fmt.Errorf("reversePort and userPort must differ")
	}
	switch s.Transport {
	case "tcp", "ws", "xhttp":
	default:
		return fmt.Errorf("transport must be tcp, ws or xhttp")
	}
	if strings.TrimSpace(s.EntryHost) == "" {
		return fmt.Errorf("entryHost (Iran public IP/domain) is required")
	}
	if s.Role == RoleEntry && (s.CertFile == "" || s.KeyFile == "") {
		return fmt.Errorf("certFile and keyFile are required on entry (TLS inbounds)")
	}
	switch s.SslMethod {
	case "", "existing", "arvan", "manual", "import", "paste":
	default:
		return fmt.Errorf("sslMethod must be existing, arvan, manual, import or paste")
	}
	s.SslDomain = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s.SslDomain, "*.")))
	if !strings.HasPrefix(s.Path, "/") {
		return fmt.Errorf("path must start with /")
	}
	return nil
}

// ClientLink builds user-inbound VLESS link. Address may be Arvan
// edge domain while SNI/Host remain own domain.
func (s *Spec) ClientLink(sec *Secret) string {
	q := url.Values{}
	q.Set("type", s.Transport)
	q.Set("security", "tls")
	q.Set("sni", s.UserSNI)
	q.Set("fp", "chrome")
	if s.Transport == "ws" || s.Transport == "xhttp" {
		q.Set("host", s.UserHost)
		q.Set("path", s.Path)
	}
	if s.Transport == "xhttp" {
		q.Set("mode", "packet-up")
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s-user",
		sec.UserUUID, s.UserAddress, s.UserPort, q.Encode(), s.Name)
}
