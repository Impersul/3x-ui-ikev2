package goose

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DefaultPCSocksPort is the upstream goose-client default SOCKS5 port.
const DefaultPCSocksPort = 1080

// PCConfigFilename is the exact name the upstream Windows command
// expects next to goose-client.exe.
const PCConfigFilename = "client_config.json"

// ValidateDeployments checks Apps Script deployment entries the same
// way entry-profile validation does, normalizing IDs in place.
func ValidateDeployments(deployments []Deployment) error {
	if len(deployments) == 0 {
		return fmt.Errorf("add at least one Apps Script deployment ID")
	}
	if len(deployments) > 12 {
		return fmt.Errorf("at most 12 deployments")
	}
	for i := range deployments {
		deployments[i].ID = NormalizeDeploymentID(deployments[i].ID)
		deployments[i].Account = strings.TrimSpace(deployments[i].Account)
		if !deploymentRe.MatchString(deployments[i].ID) {
			return fmt.Errorf("deployment ID looks invalid (paste the ID or full /exec URL)")
		}
		if deployments[i].Account != "" && !accountRe.MatchString(deployments[i].Account) {
			return fmt.Errorf("account label %q is invalid", deployments[i].Account)
		}
	}
	return nil
}

type pcClientConfig struct {
	DebugTiming        bool     `json:"debug_timing"`
	SocksHost          string   `json:"socks_host"`
	SocksPort          int      `json:"socks_port"`
	GoogleHost         string   `json:"google_host"`
	SNI                []string `json:"sni"`
	ScriptKeys         []any    `json:"script_keys"`
	TunnelKey          string   `json:"tunnel_key"`
	CoalesceStepMs     int      `json:"coalesce_step_ms"`
	IdleSlotsPerBucket int      `json:"idle_slots_per_bucket"`
}

// PCClientConfigJSON renders a ready upstream goose-client
// client_config.json for a PC: local SOCKS5 -> Apps Script
// deployment(s) -> this profile's exit. Entry profiles use their
// stored deployments/settings; exit profiles take deployments from
// the export dialog (not persisted). Contains secrets: return only
// on explicit admin export, never log.
func (s *Spec) PCClientConfigJSON(key string, socksPort int, deployments []Deployment) ([]byte, error) {
	canonical, err := ParseKey(key)
	if err != nil {
		return nil, err
	}
	if socksPort == 0 {
		socksPort = DefaultPCSocksPort
	}
	if !validPort(socksPort) {
		return nil, fmt.Errorf("socksPort must be 1-65535")
	}
	cp := *s
	cp.applyDefaults()
	if cp.Role == RoleEntry && len(deployments) == 0 {
		deployments = cp.Deployments
	}
	// Copy so validation normalization never mutates stored spec data.
	deps := make([]Deployment, len(deployments))
	copy(deps, deployments)
	if err := ValidateDeployments(deps); err != nil {
		return nil, err
	}
	keys := make([]any, 0, len(deps))
	for _, d := range deps {
		if d.Account != "" {
			keys = append(keys, map[string]string{"id": d.ID, "account": d.Account})
		} else {
			keys = append(keys, d.ID)
		}
	}
	cfg := pcClientConfig{
		DebugTiming:        false,
		SocksHost:          "127.0.0.1",
		SocksPort:          socksPort,
		GoogleHost:         cp.GoogleHost,
		SNI:                cp.SNIs,
		ScriptKeys:         keys,
		TunnelKey:          canonical,
		CoalesceStepMs:     cp.CoalesceMs,
		IdleSlotsPerBucket: cp.IdleSlots,
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
