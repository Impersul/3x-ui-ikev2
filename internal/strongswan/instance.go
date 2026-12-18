package strongswan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// Instance is the desired runtime config of the one ikev2 inbound.
type Instance struct {
	InboundID int
	Tag       string
	Settings  Settings
	Clients   []Client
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

// GetManager returns the process-wide strongSwan manager singleton.
func GetManager() *Manager {
	managerOnce.Do(func() {
		manager = &Manager{DataDir: filepath.Join(config.GetDBFolderPath(), "ikev2")}
	})
	return manager
}

// InstanceFromInbound derives the desired Instance from an ikev2 inbound,
// keeping only enabled clients whose credentials swanctl can serve.
func InstanceFromInbound(ib *model.Inbound) (Instance, bool) {
	if ib == nil || ib.Protocol != model.IKEv2 {
		return Instance{}, false
	}
	var parsed struct {
		Settings
		Clients []model.Client `json:"clients"`
	}
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		return Instance{}, false
	}
	settings := parsed.Settings.WithDefaults()
	if settings.ServerAddress == "" {
		settings.ServerAddress = strings.TrimSpace(ib.ShareAddr)
	}
	if err := settings.Validate(); err != nil {
		return Instance{}, false
	}
	clients := make([]Client, 0, len(parsed.Clients))
	seen := map[string]struct{}{}
	for _, c := range parsed.Clients {
		if !c.Enable || c.Email == "" {
			continue
		}
		client := Client{Username: c.ID, Password: c.Password, Email: c.Email}
		if ValidateClient(client) != nil {
			continue
		}
		if _, dup := seen[client.Username]; dup {
			continue
		}
		seen[client.Username] = struct{}{}
		clients = append(clients, client)
	}
	if len(clients) == 0 {
		return Instance{}, false
	}
	return Instance{InboundID: ib.Id, Tag: ib.Tag, Settings: settings, Clients: clients}, true
}

// fingerprint identifies settings+clients regardless of client order.
func (inst Instance) fingerprint() string {
	clients := slices.Clone(inst.Clients)
	sort.Slice(clients, func(i, j int) bool { return clients[i].Username < clients[j].Username })
	raw, _ := json.Marshal(struct {
		Settings Settings
		Clients  []Client
	}{inst.Settings.WithDefaults(), clients})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type counterKey struct {
	ikeID    int
	username string
}

// Reconcile makes strongSwan match desired; nil removes the panel fragment.
// Config is re-applied only when the fingerprint changed, but session limits
// are enforced on every call so the 10s job also drops excess sessions.
func (m *Manager) Reconcile(ctx context.Context, desired *Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if desired == nil {
		if m.state == stateRemoved {
			return nil
		}
		if err := m.Remove(ctx); err != nil && !errors.Is(err, ErrNotInstalled) {
			return err
		}
		m.state = stateRemoved
		m.appliedFP = ""
		m.desired = nil
		m.counters = nil
		return nil
	}
	if err := desired.Settings.Validate(); err != nil {
		return err
	}
	fp := desired.fingerprint()
	if m.state != stateApplied || fp != m.appliedFP {
		prev := m.desired
		if err := m.Apply(ctx, desired.Settings, desired.Clients); err != nil {
			return err
		}
		m.state = stateApplied
		m.appliedFP = fp
		// Network setup must not undo a good config apply; surface it via
		// LastNetworkError and the log instead of failing reconcile.
		if prev != nil && (prev.Settings.WithDefaults().PoolCIDR != desired.Settings.WithDefaults().PoolCIDR ||
			prev.Settings.WithDefaults().MSSClamp != desired.Settings.WithDefaults().MSSClamp) {
			m.removeNetwork(ctx, prev.Settings)
		}
		m.networkErr = m.EnsureNetwork(ctx, desired.Settings)
		if m.networkErr != nil {
			logger.Warning("ikev2: network setup failed:", m.networkErr)
		}
	}
	inst := *desired
	m.desired = &inst
	return m.enforceSessionsLocked(ctx, desired)
}

// LastNetworkError reports the last EnsureNetwork failure, if any.
func (m *Manager) LastNetworkError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.networkErr
}

// enforceSessionsLocked drops sessions of unknown users and sessions beyond
// MaxSessionsPerUser, keeping the earliest-listed ones.
func (m *Manager) enforceSessionsLocked(ctx context.Context, desired *Instance) error {
	sessions, err := m.Sessions(ctx)
	if err != nil {
		if errors.Is(err, ErrNotInstalled) {
			return nil
		}
		return err
	}
	allowed := make(map[string]struct{}, len(desired.Clients))
	for _, c := range desired.Clients {
		allowed[c.Username] = struct{}{}
	}
	maxSessions := desired.Settings.WithDefaults().MaxSessionsPerUser
	counts := map[string]int{}
	var errs []error
	for _, sess := range sessions {
		if _, ok := allowed[sess.Username]; !ok {
			if err := m.Terminate(ctx, sess.IKEID); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		counts[sess.Username]++
		if counts[sess.Username] > maxSessions {
			if err := m.Terminate(ctx, sess.IKEID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// CollectTraffic returns per-email deltas and currently online emails.
// A session seen for the first time only sets its baseline, so a panel
// restart never double-counts bytes an existing SA already reported.
func (m *Manager) CollectTraffic(ctx context.Context) ([]Traffic, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sessions, err := m.Sessions(ctx)
	if err != nil {
		return nil, nil, err
	}
	emailByUser := map[string]string{}
	tag := ""
	if m.desired != nil {
		tag = m.desired.Tag
		for _, c := range m.desired.Clients {
			emailByUser[c.Username] = c.Email
		}
	}
	if m.counters == nil {
		m.counters = map[counterKey]Session{}
	}
	next := make(map[counterKey]Session, len(sessions))
	byEmail := map[string]*Traffic{}
	onlineSeen := map[string]struct{}{}
	var online []string
	for _, sess := range sessions {
		key := counterKey{ikeID: sess.IKEID, username: sess.Username}
		next[key] = sess
		email, known := emailByUser[sess.Username]
		if !known {
			continue
		}
		if _, dup := onlineSeen[email]; !dup {
			onlineSeen[email] = struct{}{}
			online = append(online, email)
		}
		prev, had := m.counters[key]
		if !had {
			continue
		}
		up := delta(sess.BytesIn, prev.BytesIn)
		down := delta(sess.BytesOut, prev.BytesOut)
		if up == 0 && down == 0 {
			continue
		}
		entry, ok := byEmail[email]
		if !ok {
			entry = &Traffic{Tag: tag, Email: email}
			byEmail[email] = entry
		}
		entry.Up += up
		entry.Down += down
	}
	m.counters = next
	out := make([]Traffic, 0, len(byEmail))
	for _, entry := range byEmail {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	sort.Strings(online)
	return out, online, nil
}

// delta handles a counter reset (CHILD rekey) by counting the new value.
func delta(cur, prev int64) int64 {
	if cur < prev {
		return max(cur, 0)
	}
	return cur - prev
}

// HasClient reports whether email is in the currently desired client set.
func (m *Manager) HasClient(email string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.desired == nil {
		return false
	}
	for _, c := range m.desired.Clients {
		if c.Email == email {
			return true
		}
	}
	return false
}

// DesiredInboundID returns the inbound the loaded config belongs to, or 0.
func (m *Manager) DesiredInboundID() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.desired == nil {
		return 0
	}
	return m.desired.InboundID
}
