package dnstunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// Client is one panel client as the runtime sees it. ID is the
// identity input (zone+key derivation); Email is the traffic identity.
type Client struct {
	ID     string
	Email  string
	Rotate int
	// Engines is the effective enable set (inbound AND client).
	Engines    Engines
	TotalBytes int64 // 0 = unlimited
	UsedBytes  int64 // snapshot at reconcile; live quota uses Authorize
	ExpiryTime int64 // unix ms, 0 = never; negative = starts on first use
}

// Instance is the desired runtime config of the one dnstunnel inbound.
type Instance struct {
	InboundID int
	Tag       string
	Port      int
	Listen    string // configured inbound Address; "" or 0.0.0.0 on port 53 auto-binds the primary IPv4
	// EffectiveListen/AutoBind/AutoBindKind/BindWarning are filled by the manager
	// at reconcile time (see ResolveListenAddress); they are runtime
	// state, never persisted, so an existing inbound with an empty
	// Address heals on restart with no DB migration.
	EffectiveListen string
	AutoBind        bool
	AutoBindKind    BindKind
	BindWarning     string
	Settings        Settings
	Clients         []Client
	// Authorize is the service layer's live quota/active check. The
	// runtime-only path (InstanceFromInbound) leaves it nil and the
	// meter falls back to the client snapshots until the job's
	// reconcile installs the real callback.
	Authorize AuthorizeFunc
}

// Traffic is a per-client byte delta since the previous CollectTraffic.
type Traffic struct {
	Tag   string
	Email string
	Up    int64
	Down  int64
}

var (
	managerOnce sync.Once
	manager     *Manager
)

// GetManager returns the process-wide Soar manager singleton.
func GetManager() *Manager {
	managerOnce.Do(func() {
		manager = &Manager{DataDir: filepath.Join(config.GetDBFolderPath(), "dnstunnel")}
	})
	return manager
}

// settingsClients is the settings JSON shape: Settings fields plus the
// panel client list carrying dnstunnelRotate.
type settingsClients struct {
	Settings
	Clients []struct {
		model.Client
		DnstunnelRotate int     `json:"dnstunnelRotate"`
		Engines         Engines `json:"engines"`
	} `json:"clients"`
}

// ClientMeta is the dnstunnel-specific per-client settings.
type ClientMeta struct {
	Rotate  int
	Engines Engines
}

// ParseSettingsClients decodes inbound settings into Settings plus
// per-client dnstunnel meta keyed by email.
func ParseSettingsClients(raw string) (Settings, map[string]ClientMeta, error) {
	var parsed settingsClients
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return Settings{}, nil, err
	}
	meta := make(map[string]ClientMeta, len(parsed.Clients))
	for _, c := range parsed.Clients {
		meta[c.Email] = ClientMeta{Rotate: c.DnstunnelRotate, Engines: c.Engines.WithDefaults()}
	}
	return parsed.WithDefaults(), meta, nil
}

// effectiveEngines ANDs inbound and client engine toggles.
func effectiveEngines(inbound, client Engines) Engines {
	and := func(a, b *bool) *bool {
		v := (a == nil || *a) && (b == nil || *b)
		return &v
	}
	return Engines{
		Soar:      and(inbound.Soar, client.Soar),
		Cotten:    and(inbound.Cotten, client.Cotten),
		Masterdns: and(inbound.Masterdns, client.Masterdns),
	}
}

// InstanceFromInbound derives the desired Instance from a dnstunnel
// inbound, keeping only enabled, unexpired clients with a usable ID.
// It returns ok=false when the inbound cannot serve at all (wrong
// protocol, invalid settings, no base zone, no clients); callers
// reconcile nil in that case, which stops the listener.
func InstanceFromInbound(ib *model.Inbound) (Instance, bool) {
	if ib == nil || ib.Protocol != model.Dnstunnel {
		return Instance{}, false
	}
	var parsed settingsClients
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		return Instance{}, false
	}
	settings := parsed.WithDefaults()
	if err := settings.Validate(); err != nil || !settings.Configured() {
		return Instance{}, false
	}
	port := ib.Port
	if port == 0 {
		port = DefaultPort
	}
	now := time.Now().UnixMilli()
	clients := make([]Client, 0, len(parsed.Clients))
	seen := map[string]struct{}{}
	for _, c := range parsed.Clients {
		if !c.Enable || c.Email == "" || c.ID == "" {
			continue
		}
		if c.ExpiryTime > 0 && c.ExpiryTime <= now {
			continue
		}
		if _, dup := seen[c.ID]; dup {
			continue
		}
		seen[c.ID] = struct{}{}
		engines := effectiveEngines(settings.Engines, c.Engines)
		if !engines.AnyEnabled() {
			continue
		}
		clients = append(clients, Client{
			ID:         c.ID,
			Email:      c.Email,
			Rotate:     c.DnstunnelRotate,
			Engines:    engines,
			TotalBytes: c.TotalGB,
			ExpiryTime: c.ExpiryTime,
		})
	}
	// Zero clients still serves: the listener answers NS/SOA so the
	// operator can verify delegation before adding accounts.
	return Instance{
		InboundID: ib.Id, Tag: ib.Tag, Port: port, Listen: ib.Listen,
		Settings: settings, Clients: clients,
	}, true
}

// fingerprint identifies the serving config regardless of client
// order. UsedBytes and Authorize are excluded: they refresh on every
// job reconcile and must not restart the listener.
func (inst Instance) fingerprint() string {
	clients := slices.Clone(inst.Clients)
	for i := range clients {
		clients[i].UsedBytes = 0
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
	raw, _ := json.Marshal(struct {
		InboundID       int
		Port            int
		Listen          string
		EffectiveListen string
		Settings        Settings
		Clients         []Client
	}{inst.InboundID, inst.Port, inst.Listen, inst.effectiveListen(), inst.Settings.WithDefaults(), clients})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// listenerKey identifies the socket + zone part of the config; when
// only clients/policy change the listener (and other clients'
// sessions) survive the reconcile.
func (inst Instance) listenerKey() string {
	s := inst.Settings.WithDefaults()
	return inst.effectiveListen() + "|" + itoa(inst.Port) + "|" + s.BaseZone + "|" + s.NameserverHost
}

// effectiveListen is the address the socket binds: the manager's
// resolved address when present, else the configured Address.
func (inst Instance) effectiveListen() string {
	if inst.EffectiveListen != "" {
		return inst.EffectiveListen
	}
	return inst.Listen
}

func itoa(n int) string { return strconv.Itoa(n) }
