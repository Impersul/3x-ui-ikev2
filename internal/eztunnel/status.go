package eztunnel

import (
	"encoding/json"
	"time"
)

// CarrierStatus is one carrier's health for the panel cards.
type CarrierStatus struct {
	Transport string  `json:"transport"`
	Port      int     `json:"port"`
	State     string  `json:"state"` // healthy|degraded|down|starting|unknown
	Reason    string  `json:"reason,omitempty"`
	Active    bool    `json:"active"`
	Streams   int     `json:"streams,omitempty"`
	Capacity  float64 `json:"capacityMbps,omitempty"`
}

// Status is the panel view of one tunnel.
type Status struct {
	Name      string          `json:"name"`
	Installed bool            `json:"installed"` // binary present
	Service   string          `json:"service"`   // active|inactive|failed|unknown
	Connected bool            `json:"connected"` // at least one session
	Sessions  int             `json:"sessions"`
	RTTMs     float64         `json:"rttMs,omitempty"`
	Switches  int             `json:"switches,omitempty"`
	Spread    bool            `json:"spread,omitempty"`
	Carriers  []CarrierStatus `json:"carriers"`
	Error     string          `json:"error,omitempty"`
	CheckedAt time.Time       `json:"checkedAt"`
}

// raw control-socket status shapes (subset we consume).
type rawStatus struct {
	Sessions int       `json:"sessions"`
	RTTMs    []float64 `json:"rtt_ms"`
	Failover *struct {
		Active   int  `json:"active"`
		Switches int  `json:"switches"`
		Spread   bool `json:"spread"`
		Carriers []struct {
			State    string  `json:"state"`
			Reason   string  `json:"reason"`
			Streams  int     `json:"streams"`
			Capacity float64 `json:"capacity_mbps"`
		} `json:"carriers"`
	} `json:"failover"`
}

// ParseStatus maps a control-socket status reply onto the spec's
// carriers. service is the systemd state string.
func ParseStatus(spec *Spec, service string, installed bool, reply []byte) *Status {
	st := &Status{
		Name: spec.Name, Installed: installed, Service: service,
		CheckedAt: time.Now(),
	}
	carriers := spec.EnabledCarriers()
	for _, c := range carriers {
		st.Carriers = append(st.Carriers, CarrierStatus{
			Transport: c.Transport, Port: c.Port, State: "unknown",
		})
	}
	if len(reply) == 0 {
		if service == "active" {
			st.Error = "tunnel is running but status is not answering yet"
		}
		return st
	}
	var raw rawStatus
	if err := json.Unmarshal(reply, &raw); err != nil {
		st.Error = "status reply could not be read"
		return st
	}
	st.Sessions = raw.Sessions
	st.Connected = raw.Sessions > 0
	best := 0.0
	for _, r := range raw.RTTMs {
		if r > 0 && (best == 0 || r < best) {
			best = r
		}
	}
	st.RTTMs = best
	if raw.Failover != nil {
		st.Switches = raw.Failover.Switches
		st.Spread = raw.Failover.Spread
		for i := range st.Carriers {
			if i < len(raw.Failover.Carriers) {
				rc := raw.Failover.Carriers[i]
				if rc.State != "" {
					st.Carriers[i].State = rc.State
				}
				st.Carriers[i].Reason = rc.Reason
				st.Carriers[i].Streams = rc.Streams
				st.Carriers[i].Capacity = rc.Capacity
			}
			st.Carriers[i].Active = raw.Failover.Active == i+1
		}
	} else if len(st.Carriers) == 1 {
		st.Carriers[0].Active = true
		if st.Connected {
			st.Carriers[0].State = "healthy"
		} else if service == "active" {
			st.Carriers[0].State = "starting"
			st.Carriers[0].Reason = "waiting for the other server"
		} else {
			st.Carriers[0].State = "down"
		}
	}
	return st
}
