package dnstunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cotten "cottendns-go/server"
	masterdns "masterdnsvpn-go/server"

	"github.com/getlantern/soar"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// ErrNotConfigured means the desired inbound has no base zone yet;
// the listener stays down until the operator sets one.
var ErrNotConfigured = errors.New("dnstunnel: base zone is not configured")

// Status is the Protocol-tab header payload.
type Status struct {
	Installed     bool   `json:"installed"` // always true: in-process libraries
	Version       string `json:"version"`   // Soar library version
	Running       bool   `json:"running"`
	ListenAddress string `json:"listenAddress"` // effective bind address (host:port)
	// AutoBind reports ListenAddress was auto-detected as the
	// primary IPv4 (empty/0.0.0.0 Address on port 53).
	AutoBind bool `json:"autoBind"`
	// AutoBindKind is "private" for a private IPv4 behind cloud
	// NAT or "primary" for the public IPv4 of a public-only host;
	// empty when AutoBind is false.
	AutoBindKind string `json:"autoBindKind,omitempty"`
	// BindWarning explains a wildcard fallback when auto-detection
	// found no usable IPv4.
	BindWarning   string `json:"bindWarning,omitempty"`
	BaseZone      string `json:"baseZone"`
	ActiveClients int    `json:"activeClients"`
	// Engines reports which engines the desired inbound enables.
	Engines map[string]bool `json:"engines"`
	// Sessions is best-effort: Cotten/MasterDNS session counts plus
	// Soar clients currently holding at least one stream (upstream
	// Soar exposes no server metrics).
	Sessions int    `json:"sessions"`
	Error    string `json:"error,omitempty"`
}

// Manager owns the single UDP+TCP listener and per-client engine
// instances (Soar goroutine, Cotten/MasterDNS embedded servers),
// demultiplexed by qname: <label>.<base> is Soar, cot.<label>.<base>
// is CottenDNS, mdns-1.<label>.<base> is MasterDNS.
type Manager struct {
	DataDir string // panel-private dir holding master.key
	// MasterSecret overrides the on-disk secret in tests.
	MasterSecret []byte
	// bindDetector overrides IPv4 auto-detection in tests;
	// nil uses the system detector.
	bindDetector *bindDetector

	mu              sync.Mutex
	desired         *Instance
	appliedFP       string
	listenerFP      string
	manualStop      bool
	lastErr         error
	lastBindWarning string

	udp    net.PacketConn
	tcp    net.Listener
	cancel context.CancelFunc

	clients  map[string]*clientRuntime // by zone label
	counters map[string]*counter       // by email
	streams  map[string]int            // open streams by email
	jobs     chan engineJob            // Cotten/MasterDNS HandleDNS queue
}

// engineJob is one Cotten/MasterDNS query awaiting a worker.
// Per-account queue cap (256) keeps one noisy account from starving
// the shared queue; excess queries are dropped so resolvers retry.
type engineJob struct {
	rt     *clientRuntime
	engine string
	query  []byte
	tcp    bool
	reply  func([]byte)
}

const maxAccountDNSJobs = 256

type clientRuntime struct {
	client   Client
	identity Identity
	settings Settings
	egress   *egress
	vpc      *virtualPacketConn // Soar only
	soarLog  *soarLogHandler    // coalesced Soar diagnostics sink
	cotten   *cotten.Server
	master   *masterdns.Server
	cancel   context.CancelFunc
	alive    atomic.Bool
	queued   atomic.Int64
	fp       string
}

func (m *Manager) detector() bindDetector {
	if m.bindDetector != nil {
		return *m.bindDetector
	}
	return defaultBindDetector()
}

func (m *Manager) masterSecret() ([]byte, error) {
	if len(m.MasterSecret) == 32 {
		return m.MasterSecret, nil
	}
	return LoadOrCreateMasterSecret(m.DataDir)
}

// IdentityFor derives one client's identity under the manager's
// master secret (used for profile issuance).
func (m *Manager) IdentityFor(inboundID int, clientID string, rotate int, baseZone string) (Identity, error) {
	master, err := m.masterSecret()
	if err != nil {
		return Identity{}, err
	}
	return DeriveIdentity(master, inboundID, clientID, rotate, baseZone), nil
}

// ProfileLinkFor renders one client's profile link for one engine.
func (m *Manager) ProfileLinkFor(inst Instance, client Client, engine string) (string, error) {
	settings := inst.Settings.WithDefaults()
	if !settings.Configured() {
		return "", ErrNotConfigured
	}
	if !ValidEngine(engine) {
		return "", fmt.Errorf("dnstunnel: unknown engine %q", engine)
	}
	id, err := m.IdentityFor(inst.InboundID, client.ID, client.Rotate, settings.BaseZone)
	if err != nil {
		return "", err
	}
	return ProfileLink(settings, engine, client.Email, id)
}

// Reconcile makes the listener match desired; nil stops it. Client
// add/remove/rotate within the same listener config only touches the
// affected runtimes. A manual Stop sticks across reconciles with an
// unchanged fingerprint (the 10s job must not resurrect it); a config
// change or ReconcileForce starts it again.
func (m *Manager) Reconcile(ctx context.Context, desired *Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcileLocked(ctx, desired, false)
}

// ReconcileForce is Reconcile with a forced listener restart, for the
// panel's start/restart/reload service actions.
func (m *Manager) ReconcileForce(ctx context.Context, desired *Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.manualStop = false
	return m.reconcileLocked(ctx, desired, true)
}

func (m *Manager) reconcileLocked(_ context.Context, desired *Instance, force bool) error {
	if desired == nil {
		m.stopLocked()
		m.desired = nil
		m.appliedFP = ""
		m.manualStop = false
		m.lastErr = nil
		m.lastBindWarning = ""
		return nil
	}
	settings := desired.Settings.WithDefaults()
	desired.Settings = settings
	// Resolve the effective bind address on every reconcile so an
	// empty Address heals after update/restart and a changed
	// primary IPv4 (DHCP, server move) restarts the listener via
	// the fingerprint instead of serving a stale address.
	resolved := *desired
	resolution := m.detector().resolve(resolved.Listen, resolved.Port)
	resolved.EffectiveListen = resolution.Address
	resolved.AutoBind = resolution.Auto
	resolved.AutoBindKind = resolution.Kind
	resolved.BindWarning = resolution.Warning
	desired = &resolved
	if resolution.Warning != "" && resolution.Warning != m.lastBindWarning {
		logger.Warning("dnstunnel:", resolution.Warning)
	}
	m.lastBindWarning = resolution.Warning
	if err := settings.Validate(); err != nil {
		m.lastErr = err
		return err
	}
	if !settings.Configured() {
		m.stopLocked()
		inst := *desired
		m.desired = &inst
		m.appliedFP = desired.fingerprint()
		m.lastErr = ErrNotConfigured
		return ErrNotConfigured
	}
	fp := desired.fingerprint()
	inst := *desired
	m.desired = &inst
	if !force && fp == m.appliedFP && (m.udp != nil || m.manualStop) {
		// Same serving config: refresh live snapshots/callback only.
		m.refreshSnapshotsLocked(desired)
		return m.lastErr
	}
	if m.manualStop && !force && fp == m.appliedFP {
		return nil
	}
	m.manualStop = false
	if err := m.applyLocked(desired, force); err != nil {
		m.lastErr = err
		return err
	}
	m.appliedFP = fp
	m.lastErr = nil
	return nil
}

// refreshSnapshotsLocked updates authorize callbacks and quota
// snapshots on live runtimes without restarting anything.
func (m *Manager) refreshSnapshotsLocked(desired *Instance) {
	byID := make(map[string]Client, len(desired.Clients))
	for _, c := range desired.Clients {
		byID[c.ID] = c
	}
	for _, rt := range m.clients {
		if c, ok := byID[rt.client.ID]; ok {
			rt.client = c
			rt.egress.setSnapshot(c, desired.Authorize)
		}
	}
}

func (m *Manager) applyLocked(desired *Instance, force bool) error {
	master, err := m.masterSecret()
	if err != nil {
		return err
	}
	if force || m.udp == nil || m.listenerFP != desired.listenerKey() {
		m.stopLocked()
		if err := m.startListenerLocked(desired); err != nil {
			return err
		}
		m.listenerFP = desired.listenerKey()
	}
	// Diff client runtimes by label.
	want := make(map[string]Client, len(desired.Clients))
	identities := make(map[string]Identity, len(desired.Clients))
	for _, c := range desired.Clients {
		id := DeriveIdentity(master, desired.InboundID, c.ID, c.Rotate, desired.Settings.BaseZone)
		want[id.Label] = c
		identities[id.Label] = id
	}
	for label, rt := range m.clients {
		c, ok := want[label]
		if !ok || rt.fp != runtimeFP(desired, c) {
			rt.stop()
			delete(m.clients, label)
		}
	}
	for label, c := range want {
		if _, ok := m.clients[label]; ok {
			continue
		}
		rt := m.startRuntimeLocked(desired, c, identities[label])
		m.clients[label] = rt
	}
	m.refreshSnapshotsLocked(desired)
	return nil
}

func runtimeFP(inst *Instance, c Client) string {
	s := inst.Settings.WithDefaults()
	return fmt.Sprintf("%s|%d|%v|%v|%v|%v|%v|%d|%d|%d|%d", c.ID, c.Rotate,
		c.Engines.Enabled(EngineSoar), c.Engines.Enabled(EngineCotten), c.Engines.Enabled(EngineMasterDNS),
		s.AllowPorts, s.AllowPrivate, s.MaxSessions, s.CottenMaxSessions, s.MasterdnsMaxSessions, s.MaxStreams)
}

// soarLogHandler forwards Soar engine diagnostics (warnings/errors)
// into the panel log with a dnstunnel prefix, coalesced to at most
// one line per 10s per runtime so a noisy resolver path cannot flood
// the journal. Attributes are rendered as key=value; engine attrs
// carry addresses/errors only, never keys or query payloads.
type soarLogHandler struct {
	zone string
	mu   sync.Mutex
	last time.Time
	// sink is logger.Warning in production; tests capture lines.
	sink func(args ...any)
}

func newSoarLogger(zone string) *slog.Logger {
	return slog.New(&soarLogHandler{zone: zone, sink: logger.Warning})
}

// noteQueueDrop logs a Soar queue-full drop through the same
// coalescing handler (at most one line per 10s per runtime).
func (h *soarLogHandler) noteQueueDrop() {
	if h == nil {
		return
	}
	_ = h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelWarn, "query queue full, dropping (resolver retries)", 0))
}

func (h *soarLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

func (h *soarLogHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	if time.Since(h.last) < 10*time.Second {
		h.mu.Unlock()
		return nil
	}
	h.last = time.Now()
	h.mu.Unlock()
	var sb strings.Builder
	sb.WriteString("dnstunnel: soar ")
	sb.WriteString(h.zone)
	sb.WriteString(" ")
	sb.WriteString(strings.ToLower(r.Level.String()))
	sb.WriteString(": ")
	sb.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		sb.WriteString(" ")
		sb.WriteString(a.Key)
		sb.WriteString("=")
		sb.WriteString(a.Value.String())
		return true
	})
	h.sink(sb.String())
	return nil
}

func (h *soarLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *soarLogHandler) WithGroup(string) slog.Handler      { return h }

func (m *Manager) startRuntimeLocked(inst *Instance, c Client, id Identity) *clientRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &clientRuntime{
		client:   c,
		identity: id,
		settings: inst.Settings,
		cancel:   cancel,
		fp:       runtimeFP(inst, c),
	}
	rt.alive.Store(true)
	rt.egress = &egress{
		manager:  m,
		settings: inst.Settings,
		alive:    rt.alive.Load,
	}
	rt.egress.setSnapshot(c, inst.Authorize)
	if c.Engines.Enabled(EngineSoar) {
		rt.vpc = newVirtualPacketConn(m, m.udp.LocalAddr())
		rt.soarLog = &soarLogHandler{zone: id.Zone, sink: logger.Warning}
		cfg := soar.ServerConfig{
			Zone:            id.Zone,
			PrivateKey:      id.PrivateKey,
			Dial:            rt.egress.dial,
			MaxSessions:     inst.Settings.MaxSessions,
			MaxTotalStreams: inst.Settings.MaxStreams,
			MaxStreams:      inst.Settings.MaxStreams,
			Logger:          slog.New(rt.soarLog),
		}
		go func() {
			if err := soar.Serve(ctx, rt.vpc, cfg); err != nil && ctx.Err() == nil {
				logger.Warning("dnstunnel: soar serve", id.Zone, "failed:", err)
			}
		}()
	}
	if c.Engines.Enabled(EngineCotten) {
		engine, err := cotten.New(ctx, cotten.Config{
			Domain:               id.EngineZone(EngineCotten),
			Key:                  id.CottenKey,
			MaxActiveSessions:    inst.Settings.CottenMaxSessions,
			MaxStreamsPerSession: inst.Settings.MaxStreams,
			Allowed:              rt.egress.allowed,
			DialContext:          rt.egress.dial,
			ExchangeDNS:          rt.egress.exchangeDNS,
		})
		if err != nil {
			logger.Warning("dnstunnel: cotten start", id.Zone, "failed:", err)
		} else {
			rt.cotten = engine
		}
	}
	if c.Engines.Enabled(EngineMasterDNS) {
		engine, err := masterdns.New(ctx, masterdns.Config{
			Domain:               id.EngineZone(EngineMasterDNS),
			Key:                  id.MasterDNSKey,
			MaxActiveSessions:    inst.Settings.MasterdnsMaxSessions,
			MaxStreamsPerSession: inst.Settings.MaxStreams,
			Allowed:              rt.egress.allowed,
			DialContext:          rt.egress.dial,
			ExchangeDNS:          rt.egress.exchangeDNS,
		})
		if err != nil {
			logger.Warning("dnstunnel: masterdns start", id.Zone, "failed:", err)
		} else {
			rt.master = engine
		}
	}
	return rt
}

func (rt *clientRuntime) stop() {
	rt.alive.Store(false)
	rt.cancel()
	if rt.vpc != nil {
		rt.vpc.Close()
	}
	if rt.cotten != nil {
		_ = rt.cotten.Close()
	}
	if rt.master != nil {
		_ = rt.master.Close()
	}
}

// handleEngineQuery runs one Cotten/MasterDNS query on a worker.
func (rt *clientRuntime) handleEngineQuery(engine string, query []byte, tcp bool) []byte {
	if !rt.alive.Load() {
		return nil
	}
	switch engine {
	case EngineCotten:
		if rt.cotten == nil {
			return nil
		}
		if tcp {
			return rt.cotten.HandleDNSTCP(query)
		}
		return rt.cotten.HandleDNS(query)
	case EngineMasterDNS:
		if rt.master == nil {
			return nil
		}
		if tcp {
			return rt.master.HandleDNSTCP(query)
		}
		return rt.master.HandleDNS(query)
	}
	return nil
}

func (rt *clientRuntime) sessionCount() int {
	n := 0
	if rt.cotten != nil {
		n += rt.cotten.SessionCount()
	}
	if rt.master != nil {
		n += rt.master.SessionCount()
	}
	return n
}

func (m *Manager) startListenerLocked(desired *Instance) error {
	addr := net.JoinHostPort(desired.effectiveListen(), strconv.Itoa(desired.Port))
	lc := net.ListenConfig{}
	udp, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return fmt.Errorf("dnstunnel: listen udp %s: %w", addr, err)
	}
	tcp, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		_ = udp.Close()
		return fmt.Errorf("dnstunnel: listen tcp %s: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.udp, m.tcp, m.cancel = udp, tcp, cancel
	m.clients = make(map[string]*clientRuntime)
	m.jobs = make(chan engineJob, 4096)
	for range min(max(runtime.GOMAXPROCS(0), 2), 8) {
		go m.engineWorker(ctx, m.jobs)
	}
	go m.serveUDP(ctx, udp, desired.Settings)
	go m.serveTCP(ctx, tcp, desired.Settings)
	return nil
}

func (m *Manager) stopLocked() {
	for _, rt := range m.clients {
		rt.stop()
	}
	m.clients = nil
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.udp != nil {
		_ = m.udp.Close()
		m.udp = nil
	}
	if m.tcp != nil {
		_ = m.tcp.Close()
		m.tcp = nil
	}
	m.listenerFP = ""
	m.jobs = nil
}

func (m *Manager) engineWorker(ctx context.Context, jobs chan engineJob) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-jobs:
			job.rt.queued.Add(-1)
			job.reply(job.rt.handleEngineQuery(job.engine, job.query, job.tcp))
		}
	}
}

// queueEngineJob enqueues a Cotten/MasterDNS query under the
// per-account cap; false means drop (resolver retries).
func (m *Manager) queueEngineJob(job engineJob) bool {
	if job.rt.queued.Add(1) > maxAccountDNSJobs {
		job.rt.queued.Add(-1)
		return false
	}
	m.mu.Lock()
	jobs := m.jobs
	m.mu.Unlock()
	if jobs == nil {
		job.rt.queued.Add(-1)
		return false
	}
	select {
	case jobs <- job:
		return true
	default:
		job.rt.queued.Add(-1)
		return false
	}
}

// Stop halts the listener (service action). Desired config is kept
// for status; the stop sticks until start/restart or a config change.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.manualStop = true
	m.stopLocked()
}

// Control runs a service action when no desired instance exists or
// for stop; start/restart/reload with a desired instance go through
// ReconcileForce in the service layer.
func (m *Manager) Control(action string) error {
	switch action {
	case "stop":
		m.Stop()
		return nil
	case "start", "restart", "reload":
		m.mu.Lock()
		desired := m.desired
		m.mu.Unlock()
		if desired == nil {
			return nil
		}
		return m.ReconcileForce(context.Background(), desired)
	default:
		return fmt.Errorf("dnstunnel: unknown service action %q", action)
	}
}

// DesiredInboundID returns the inbound the listener belongs to, or 0.
func (m *Manager) DesiredInboundID() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.desired == nil {
		return 0
	}
	return m.desired.InboundID
}

// HasClient reports whether email is in the currently desired set.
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

// Status reports listener state for the Protocol tab.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Installed: true, Version: SoarVersion, Running: m.udp != nil}
	if m.desired != nil {
		st.BaseZone = m.desired.Settings.BaseZone
		st.ActiveClients = len(m.clients)
		eng := m.desired.Settings.Engines
		st.Engines = map[string]bool{
			EngineSoar:      eng.Enabled(EngineSoar),
			EngineCotten:    eng.Enabled(EngineCotten),
			EngineMasterDNS: eng.Enabled(EngineMasterDNS),
		}
		listen := m.desired.effectiveListen()
		if listen == "" {
			listen = "0.0.0.0"
		}
		st.ListenAddress = net.JoinHostPort(listen, strconv.Itoa(m.desired.Port))
		st.AutoBind = m.desired.AutoBind
		st.AutoBindKind = string(m.desired.AutoBindKind)
		st.BindWarning = m.desired.BindWarning
	}
	if m.lastErr != nil {
		st.Error = m.lastErr.Error()
	}
	for _, n := range m.streams {
		if n > 0 {
			st.Sessions++
		}
	}
	for _, rt := range m.clients {
		st.Sessions += rt.sessionCount()
	}
	return st
}

// Pending returns counted-but-undrained plus reserved bytes for one
// client; the service authorize callback subtracts it from quota.
func (m *Manager) Pending(email string) int64 {
	return m.counterFor(email).pending()
}

func (m *Manager) counterFor(email string) *counter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counters == nil {
		m.counters = make(map[string]*counter)
	}
	c, ok := m.counters[email]
	if !ok {
		c = &counter{}
		m.counters[email] = c
	}
	return c
}

func (m *Manager) acquireStream(email string, maxStreams int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.streams == nil {
		m.streams = make(map[string]int)
	}
	if maxStreams > 0 && m.streams[email] >= maxStreams {
		return false
	}
	m.streams[email]++
	return true
}

func (m *Manager) releaseStream(email string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.streams[email] > 0 {
		m.streams[email]--
	}
}

// CollectTraffic drains per-client byte deltas and reports clients
// with open streams as online. Drained bytes are removed from the
// pending counters before the caller writes them to the DB; a failed
// DB write loses that interval (same trade as the other sidecars).
func (m *Manager) CollectTraffic() ([]Traffic, []string) {
	m.mu.Lock()
	tag := ""
	if m.desired != nil {
		tag = m.desired.Tag
	}
	counters := m.counters
	var online []string
	for email, n := range m.streams {
		if n > 0 {
			online = append(online, email)
		}
	}
	m.mu.Unlock()
	var out []Traffic
	for email, c := range counters {
		up := c.up.Swap(0)
		down := c.down.Swap(0)
		if up == 0 && down == 0 {
			continue
		}
		out = append(out, Traffic{Tag: tag, Email: email, Up: up, Down: down})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	sort.Strings(online)
	return out, online
}

// --- demux ---

// routePacket dispatches one DNS message: NS/SOA control answers
// first, then tunnel payload by engine label — <label>.<base> Soar
// (UDP only, mirroring WhiteDNS: TCP Soar queries get NODATA so the
// client stays on its UDP path), cot.<label>.<base> CottenDNS,
// mdns-1.<label>.<base> MasterDNS (UDP+TCP). REFUSED outside the
// zone; NODATA+SOA inside it (unknown/disabled labels, disabled
// engines, TCP Soar). reply(nil) drops the query (queue full;
// resolver retries).
func (m *Manager) routePacket(msg []byte, addr net.Addr, settings Settings, tcp bool, reply func([]byte)) {
	q, ok := parseDNSQuestion(msg)
	if !ok {
		return
	}
	base := settings.BaseZone
	// Recursive resolvers may minimise QNAMEs at account/engine
	// labels; answer authoritative NS/SOA before tunnel routing.
	if q.qtype == dnsTypeNS || q.qtype == dnsTypeSOA || q.qname == base || q.qname == settings.NameserverHost {
		if ans := controlAnswer(msg, q, base, settings.NameserverHost); ans != nil {
			reply(ans)
			return
		}
		if q.qname == base || q.qname == settings.NameserverHost {
			reply(nodataAnswer(msg, q, base, settings.NameserverHost))
			return
		}
	}
	label, inZone := labelBeforeZone(q.qname, base)
	if !inZone {
		reply(dnsAnswer(msg, q, rcodeRefused, nil))
		return
	}
	engine := EngineSoar
	// rest is <payload...>[.<marker>].<label>; the marker, when
	// present, is the label immediately left of the account label.
	rest := q.qname[:len(q.qname)-len(base)-1]
	if parts := strings.Split(rest, "."); len(parts) >= 2 {
		switch parts[len(parts)-2] {
		case "cot":
			engine = EngineCotten
		case "mdns-1":
			engine = EngineMasterDNS
		}
	}
	m.mu.Lock()
	rt := m.clients[label]
	m.mu.Unlock()
	if rt == nil || !rt.client.Engines.Enabled(engine) {
		reply(nodataAnswer(msg, q, base, settings.NameserverHost))
		return
	}
	switch engine {
	case EngineSoar:
		// Soar is UDP-only, mirroring WhiteDNS: a TCP Soar query
		// gets NODATA and is never delivered to the engine, so a
		// client whose UDP answers look unverified cannot commit
		// to a TCP path that blackholes on strict operators.
		if tcp || rt.vpc == nil {
			reply(nodataAnswer(msg, q, base, settings.NameserverHost))
			return
		}
		if !rt.vpc.deliver(msg, addr) {
			rt.soarLog.noteQueueDrop()
			reply(nil)
		}
	case EngineCotten, EngineMasterDNS:
		job := engineJob{rt: rt, engine: engine, query: msg, tcp: tcp, reply: reply}
		if !m.queueEngineJob(job) {
			reply(nil)
		}
	}
}

func (m *Manager) serveUDP(ctx context.Context, pc net.PacketConn, settings Settings) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		m.routePacket(msg, addr, settings, false, func(ans []byte) {
			if ans != nil {
				_, _ = pc.WriteTo(ans, addr)
			}
		})
	}
}

func (m *Manager) serveTCP(ctx context.Context, ln net.Listener, settings Settings) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go m.serveTCPConn(ctx, conn, settings)
	}
}

func (m *Manager) serveTCPConn(ctx context.Context, conn net.Conn, settings Settings) {
	remote := conn.RemoteAddr()
	defer func() { _ = conn.Close() }()
	var writeMu sync.Mutex
	reply := func(ans []byte) {
		if ans == nil {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(ans)))
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, _ = conn.Write(append(hdr[:], ans...))
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint16(hdr[:]))
		if length == 0 || length > 65535 {
			return
		}
		msg := make([]byte, length)
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		m.routePacket(msg, remote, settings, true, reply)
	}
}

// virtualPacketConn is one client runtime's view of the shared
// listener: demuxed UDP queries in, answers out through the real
// UDP socket. Soar never rides TCP (see routePacket).
type virtualPacketConn struct {
	manager *Manager
	local   net.Addr
	ch      chan vpacket
	done    chan struct{}
	once    sync.Once

	mu       sync.Mutex
	deadline time.Time
}

type vpacket struct {
	data []byte
	addr net.Addr
}

func newVirtualPacketConn(m *Manager, local net.Addr) *virtualPacketConn {
	return &virtualPacketConn{
		manager: m,
		local:   local,
		ch:      make(chan vpacket, 256),
		done:    make(chan struct{}),
	}
}

func (v *virtualPacketConn) deliver(msg []byte, addr net.Addr) bool {
	select {
	case <-v.done:
		return false
	default:
	}
	select {
	case v.ch <- vpacket{data: msg, addr: addr}:
		return true
	default:
		return false
	}
}

func (v *virtualPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	v.mu.Lock()
	deadline := v.deadline
	v.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case pkt := <-v.ch:
		return copy(p, pkt.data), pkt.addr, nil
	case <-v.done:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, &net.DNSError{IsTimeout: true}
	}
}

func (v *virtualPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	v.manager.mu.Lock()
	udp := v.manager.udp
	v.manager.mu.Unlock()
	if udp == nil {
		return 0, net.ErrClosed
	}
	return udp.WriteTo(p, addr)
}

func (v *virtualPacketConn) Close() error {
	v.once.Do(func() { close(v.done) })
	return nil
}

func (v *virtualPacketConn) LocalAddr() net.Addr { return v.local }

func (v *virtualPacketConn) SetDeadline(t time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.deadline = t
	return nil
}

func (v *virtualPacketConn) SetReadDeadline(t time.Time) error { return v.SetDeadline(t) }
func (v *virtualPacketConn) SetWriteDeadline(time.Time) error  { return nil }
