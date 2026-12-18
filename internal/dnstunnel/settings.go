// Package dnstunnel runs the multi-engine DNS-tunnel inbound
// in-process: Soar, CottenDNS and MasterDNS instances per panel
// client, sharing one account identity (zone label + seed), one
// delegated base zone, one UDP+TCP 53 listener demultiplexed by
// qname, and one quota/expiry/traffic pool. It never touches Xray
// config. Account enforcement (quota, expiry, allow-ports,
// private-IP blocking, stream caps) happens in the Dial hook
// supplied to each engine instance, wrapped in a metering connection.
package dnstunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Engine names as they appear in settings, profiles and the API.
const (
	EngineSoar      = "soar"
	EngineCotten    = "cotten"
	EngineMasterDNS = "masterdns"
)

// AllEngines lists every engine in profile/subscription order.
var AllEngines = []string{EngineSoar, EngineCotten, EngineMasterDNS}

// ValidEngine reports whether name is a known engine.
func ValidEngine(name string) bool {
	for _, e := range AllEngines {
		if e == name {
			return true
		}
	}
	return false
}

// SoarVersion is the pinned upstream Soar library version (see go.mod).
const SoarVersion = "v0.2.6"

// CottenVersion is the pinned WhiteDNS/CottenDNS commit (go.mod replace).
const CottenVersion = "5e2a9045e0fb"

// MasterDNSVersion is the pinned MasterDnsVPN commit (vendored, patched).
const MasterDNSVersion = "acbf1c61f907"

// DefaultPort is the DNS port a dnstunnel inbound owns (UDP and TCP).
const DefaultPort = 53

// Soar profile country values as stored in Settings.SoarCountry.
// IR exports country "IR" in soarSettings (resolver discovery tuned
// for Iranian networks); GLOBAL exports an empty country.
const (
	SoarCountryIR     = "IR"
	SoarCountryGlobal = "GLOBAL"
)

// Soar profile preset values as stored in Settings.SoarPreset. They
// trade qname/answer size and inflight parallelism for surviving
// restrictive resolvers: stability is the safe default, performance
// restores the large-payload values for unrestricted networks.
const (
	SoarPresetStability   = "stability"
	SoarPresetBalanced    = "balanced"
	SoarPresetPerformance = "performance"
)

// Settings is the dnstunnel inbound settings JSON stored on the inbound.
// Clients ride in the same JSON object under "clients" (panel fields
// plus "dnstunnelRotate"), handled by the service layer.
type Settings struct {
	// BaseZone is the delegated zone, e.g. "soar.example.com". The
	// parent zone needs an NS record delegating it to NameserverHost.
	// Empty means "not configured yet": the inbound can be saved but
	// the listener does not start and no profile can be issued.
	BaseZone string `json:"baseZone"`
	// NameserverHost is the NS target for BaseZone. Optional: when
	// empty it defaults to "ns."+BaseZone, which sits inside the
	// delegated zone and therefore needs a glue A record in the
	// parent zone. Setting an external host (e.g.
	// "ns-soar.example.com") avoids glue.
	NameserverHost string   `json:"nameserverHost"`
	Resolvers      []string `json:"resolvers"`
	AllowPorts     []int    `json:"allowPorts"`
	AllowPrivate   bool     `json:"allowPrivate"`
	// Engines toggles which engines the inbound serves; a client can
	// further narrow its own set. Absent fields default to enabled.
	Engines Engines `json:"engines"`
	// MaxSessions caps Soar sessions per client.
	MaxSessions int `json:"maxSessions"`
	// CottenMaxSessions caps CottenDNS sessions per client.
	CottenMaxSessions int `json:"cottenMaxSessions"`
	// MasterdnsMaxSessions caps MasterDNS sessions per client (<=255:
	// MasterDNS session IDs are one byte).
	MasterdnsMaxSessions int `json:"masterdnsMaxSessions"`
	// MaxStreams caps concurrent egress streams per client across
	// all engines (shared quota pool, shared stream pool).
	MaxStreams int `json:"maxStreams"`
	// SoarCountry selects the country exported in Soar profiles:
	// "IR" (default) or "GLOBAL" (empty country in the profile).
	SoarCountry string `json:"soarCountry"`
	// SoarPreset selects the Soar profile tuning preset:
	// "stability" (default), "balanced" or "performance".
	SoarPreset string `json:"soarPreset"`
}

// Engines is a per-engine enable set. Pointer fields distinguish
// "absent" (default enabled) from an explicit false in stored JSON.
type Engines struct {
	Soar      *bool `json:"soar"`
	Cotten    *bool `json:"cotten"`
	Masterdns *bool `json:"masterdns"`
}

// Enabled reports whether an engine is on; absent means on.
func (e Engines) Enabled(engine string) bool {
	var v *bool
	switch engine {
	case EngineSoar:
		v = e.Soar
	case EngineCotten:
		v = e.Cotten
	case EngineMasterDNS:
		v = e.Masterdns
	default:
		return false
	}
	return v == nil || *v
}

// WithDefaults materializes absent toggles as explicit true so the
// stored JSON round-trips the full contract shape.
func (e Engines) WithDefaults() Engines {
	tru := true
	if e.Soar == nil {
		e.Soar = &tru
	}
	if e.Cotten == nil {
		e.Cotten = &tru
	}
	if e.Masterdns == nil {
		e.Masterdns = &tru
	}
	return e
}

// AnyEnabled reports whether at least one engine is on.
func (e Engines) AnyEnabled() bool {
	return e.Enabled(EngineSoar) || e.Enabled(EngineCotten) || e.Enabled(EngineMasterDNS)
}

// WithDefaults fills empty fields with the panel defaults and
// normalizes names to lower case without a trailing dot.
func (s Settings) WithDefaults() Settings {
	s.BaseZone = normalizeDNSName(s.BaseZone)
	s.NameserverHost = normalizeDNSName(s.NameserverHost)
	if s.NameserverHost == "" && s.BaseZone != "" {
		s.NameserverHost = "ns." + s.BaseZone
	}
	if len(s.Resolvers) == 0 {
		s.Resolvers = []string{"1.1.1.1", "8.8.8.8"}
	}
	if len(s.AllowPorts) == 0 {
		s.AllowPorts = []int{80, 443}
	}
	s.Engines = s.Engines.WithDefaults()
	// 64 was the pre-v3.12.6 default stored into every inbound's
	// JSON; heal it (and absent) to the raised default so existing
	// inbounds pick it up without a re-save. Any other explicit
	// value is the operator's and is left alone.
	if s.MaxSessions == 0 || s.MaxSessions == 64 {
		s.MaxSessions = 1024
	}
	if s.CottenMaxSessions == 0 {
		s.CottenMaxSessions = 64
	}
	if s.MasterdnsMaxSessions == 0 {
		s.MasterdnsMaxSessions = 64
	}
	if s.MaxStreams == 0 || s.MaxStreams == 64 {
		s.MaxStreams = 128
	}
	// Empty means a pre-existing inbound saved before these fields
	// existed: defaulting here gives it the IR/stability profile on
	// the next profile export without a panel re-save.
	s.SoarCountry = strings.ToUpper(strings.TrimSpace(s.SoarCountry))
	if s.SoarCountry == "" {
		s.SoarCountry = SoarCountryIR
	}
	s.SoarPreset = strings.ToLower(strings.TrimSpace(s.SoarPreset))
	if s.SoarPreset == "" {
		s.SoarPreset = SoarPresetStability
	}
	return s
}

// Validate checks the settings the listener and profiles depend on.
// An empty BaseZone is allowed (unconfigured inbound); a set one must
// be a delegable DNS name short enough to leave qname room for the
// per-client label plus tunnel payload.
func (s Settings) Validate() error {
	s = s.WithDefaults()
	if s.BaseZone != "" {
		if !ValidDNSName(s.BaseZone) {
			return fmt.Errorf("dnstunnel: invalid base zone %q", s.BaseZone)
		}
		if !strings.Contains(s.BaseZone, ".") {
			return fmt.Errorf("dnstunnel: base zone %q must be a delegated subdomain (contain a dot)", s.BaseZone)
		}
		if len(s.BaseZone) > 40 {
			return fmt.Errorf("dnstunnel: base zone %q is too long (max 40 chars; client label plus cot./mdns-1. engine labels need qname room)", s.BaseZone)
		}
	}
	if s.NameserverHost != "" && !ValidDNSName(s.NameserverHost) {
		return fmt.Errorf("dnstunnel: invalid nameserver host %q", s.NameserverHost)
	}
	for _, r := range s.Resolvers {
		if _, err := netip.ParseAddr(strings.TrimSpace(r)); err != nil {
			return fmt.Errorf("dnstunnel: resolver %q is not an IP address", r)
		}
	}
	if len(s.AllowPorts) == 0 {
		return errors.New("dnstunnel: allowPorts must not be empty")
	}
	for _, p := range s.AllowPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("dnstunnel: allowPorts entry %d out of range 1-65535", p)
		}
	}
	if s.MaxSessions < 1 || s.MaxSessions > 32768 {
		return errors.New("dnstunnel: maxSessions must be 1-32768")
	}
	if s.CottenMaxSessions < 1 || s.CottenMaxSessions > 65535 {
		return errors.New("dnstunnel: cottenMaxSessions must be 1-65535")
	}
	if s.MasterdnsMaxSessions < 1 || s.MasterdnsMaxSessions > 255 {
		return errors.New("dnstunnel: masterdnsMaxSessions must be 1-255")
	}
	if s.MaxStreams < 1 || s.MaxStreams > 256 {
		return errors.New("dnstunnel: maxStreams must be 1-256")
	}
	if s.SoarCountry != SoarCountryIR && s.SoarCountry != SoarCountryGlobal {
		return fmt.Errorf("dnstunnel: soarCountry %q must be %q or %q", s.SoarCountry, SoarCountryIR, SoarCountryGlobal)
	}
	switch s.SoarPreset {
	case SoarPresetStability, SoarPresetBalanced, SoarPresetPerformance:
	default:
		return fmt.Errorf("dnstunnel: soarPreset %q must be %q, %q or %q",
			s.SoarPreset, SoarPresetStability, SoarPresetBalanced, SoarPresetPerformance)
	}
	return nil
}

// Configured reports whether the settings can actually serve: a base
// zone is set. Validate alone permits the unconfigured state.
func (s Settings) Configured() bool {
	return s.WithDefaults().BaseZone != ""
}

func normalizeDNSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// ValidDNSName reports whether name is a syntactically valid DNS name:
// dot-separated labels of letters/digits/hyphens, no leading/trailing
// hyphen per label, total length within RFC 1035 limits. Generic on
// purpose: sibling DNS-tunnel engines share this validation.
func ValidDNSName(name string) bool {
	name = normalizeDNSName(name)
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
