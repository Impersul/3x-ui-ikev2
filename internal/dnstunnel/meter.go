package dnstunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/soar"
)

// AuthorizeFunc is the service layer's live account check, consulted
// on every dial and every metered chunk. remaining is the client's
// unspent quota in bytes (already net of bytes the manager counted
// but the traffic job has not drained yet — see Manager.Pending);
// remaining < 0 means unlimited. active=false (disabled, expired, or
// quota spent) cuts the stream.
type AuthorizeFunc func(email string) (remaining int64, active bool)

var errQuotaExhausted = errors.New("dnstunnel: client quota exhausted or account inactive")

// counter tracks one client's counted-but-undrained bytes plus
// in-flight quota reservations. mu serializes reservation checks so
// concurrent streams cannot overshoot the quota between them.
type counter struct {
	// mu serializes reserve's check-and-claim. The byte fields are
	// atomic because AuthorizeFunc (called with mu held) reads them
	// back through Manager.Pending.
	mu       sync.Mutex
	up       atomic.Int64 // counted, not yet drained to the traffic tables
	down     atomic.Int64
	reserved atomic.Int64 // bytes reserved by in-flight chunks
}

func (c *counter) pending() int64 {
	return c.up.Load() + c.down.Load() + c.reserved.Load()
}

// egress is the per-client-runtime Dial policy: destination port
// allow-list, private/own-IP blocking, stream cap, and metering.
// Traffic counts payload bytes at the destination socket (up =
// client->destination writes, down = destination->client reads);
// DNS wire overhead is not billed.
type egress struct {
	manager      *Manager
	settings     Settings
	alive        func() bool
	allowedUntil atomic.Int64
	allowedVal   atomic.Bool
	// snapshot is swapped by reconcile (quota snapshot + authorize
	// callback refresh) while dials read it concurrently.
	snapshot atomic.Pointer[egressSnapshot]
}

type egressSnapshot struct {
	client    Client
	authorize AuthorizeFunc
}

func (e *egress) setSnapshot(c Client, authorize AuthorizeFunc) {
	e.snapshot.Store(&egressSnapshot{client: c, authorize: authorize})
}

func (e *egress) snap() egressSnapshot {
	if s := e.snapshot.Load(); s != nil {
		return *s
	}
	return egressSnapshot{}
}

func (e *egress) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if e.alive != nil && !e.alive() {
		return nil, errors.New("dnstunnel: client runtime retired")
	}
	datagram := false
	switch network {
	case "tcp", "tcp4", "tcp6":
	case "udp", "udp4", "udp6":
		// Cotten/MasterDNS carry UDP (SOCKS UDP ASSOCIATE); Soar
		// only ever dials TCP. Datagrams are metered atomically.
		datagram = true
	default:
		return nil, fmt.Errorf("dnstunnel: unsupported network %q", network)
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !e.portAllowed(port) {
		return nil, fmt.Errorf("dnstunnel: destination port %s not allowed", portStr)
	}
	if err := e.checkActive(); err != nil {
		return nil, err
	}
	if !e.manager.acquireStream(e.snap().client.Email, e.settings.MaxStreams) {
		return nil, errors.New("dnstunnel: client stream limit reached")
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	if !e.settings.AllowPrivate {
		// Refuses loopback/private/link-local/CGNAT/reserved and
		// this host's own addresses, checked after resolution so
		// DNS rebinding cannot slip past.
		dialer.Control = soar.PublicOnly
	}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		e.manager.releaseStream(e.snap().client.Email)
		return nil, err
	}
	return &meterConn{Conn: conn, egress: e, datagram: datagram}, nil
}

func (e *egress) portAllowed(port int) bool {
	for _, p := range e.settings.AllowPorts {
		if p == port {
			return true
		}
	}
	return false
}

// checkActive enforces expiry from the client snapshot and, when the
// service supplied one, the live authorize callback.
func (e *egress) checkActive() error {
	snap := e.snap()
	if snap.client.ExpiryTime > 0 && snap.client.ExpiryTime <= time.Now().UnixMilli() {
		return errQuotaExhausted
	}
	if snap.authorize != nil {
		if _, active := snap.authorize(snap.client.Email); !active {
			return errQuotaExhausted
		}
	}
	return nil
}

// allowed is the Cotten/MasterDNS Allowed callback: runtime alive
// and account active. Engines may call it per query, so the live
// authorize check is cached briefly; dial/meter still check exact.
func (e *egress) allowed() bool {
	if e.alive != nil && !e.alive() {
		return false
	}
	now := time.Now().UnixMilli()
	if until := e.allowedUntil.Load(); until > now {
		return e.allowedVal.Load()
	}
	ok := e.checkActive() == nil
	e.allowedVal.Store(ok)
	e.allowedUntil.Store(now + 500)
	return ok
}

// exchangeDNS forwards a tunneled DNS query (Cotten/MasterDNS client
// resolution) to a configured resolver, metered as payload. The
// destination is operator-configured, so allow-ports/private policy
// does not apply; quota/expiry do.
func (e *egress) exchangeDNS(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > 4096 {
		return nil, errors.New("dnstunnel: invalid tunneled DNS query")
	}
	if _, ok := parseDNSQuestion(query); !ok {
		return nil, errors.New("dnstunnel: invalid tunneled DNS query")
	}
	if err := e.checkActive(); err != nil {
		return nil, err
	}
	reserved := e.reserve(len(query))
	if reserved < len(query) {
		if reserved > 0 {
			e.settle(reserved, 0, true)
		}
		return nil, errQuotaExhausted
	}
	var lastErr error
	for _, resolver := range e.settings.Resolvers {
		addr := net.JoinHostPort(resolver, "53")
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(query); err != nil {
			lastErr = err
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		e.settle(reserved, len(query), true)
		// Bill the answer down; if quota cannot cover it whole,
		// drop it rather than truncate a DNS message.
		downReserved := e.reserve(n)
		if downReserved < n {
			if downReserved > 0 {
				e.settle(downReserved, 0, false)
			}
			return nil, errQuotaExhausted
		}
		e.settle(downReserved, n, false)
		return buf[:n], nil
	}
	e.settle(reserved, 0, true)
	if lastErr == nil {
		lastErr = errors.New("dnstunnel: no resolver configured")
	}
	return nil, lastErr
}

// reserve claims up to n bytes of quota for one chunk, returning how
// many may move (0 = cut the stream). The claim is held in
// counter.reserved until settle, and AuthorizeFunc implementations
// subtract Manager.Pending (which includes reservations), so the
// check-and-claim is exact across concurrent streams. Without an
// authorize callback (runtime-only apply before the job's first
// reconcile) the client snapshot's TotalBytes/UsedBytes bound it.
func (e *egress) reserve(n int) int {
	if n <= 0 {
		return 0
	}
	snap := e.snap()
	if snap.client.ExpiryTime > 0 && snap.client.ExpiryTime <= time.Now().UnixMilli() {
		return 0
	}
	c := e.manager.counterFor(snap.client.Email)
	c.mu.Lock()
	defer c.mu.Unlock()
	var remaining int64
	if snap.authorize != nil {
		r, active := snap.authorize(snap.client.Email)
		if !active {
			return 0
		}
		remaining = r
	} else if snap.client.TotalBytes > 0 {
		remaining = snap.client.TotalBytes - snap.client.UsedBytes - c.pending()
	} else {
		remaining = -1
	}
	if remaining >= 0 {
		if remaining == 0 {
			return 0
		}
		if int64(n) > remaining {
			n = int(remaining)
		}
	}
	c.reserved.Add(int64(n))
	return n
}

// settle converts a reservation into counted bytes: moved bytes are
// billed in the given direction, the unmoved remainder is released.
func (e *egress) settle(reserved, moved int, up bool) {
	c := e.manager.counterFor(e.snap().client.Email)
	c.reserved.Add(-int64(reserved))
	if up {
		c.up.Add(int64(moved))
	} else {
		c.down.Add(int64(moved))
	}
}

// meterConn bills payload bytes and cuts the stream at the exact
// quota byte. No speed pacing: panel clients have no per-client
// speed-limit field to honor.
type meterConn struct {
	net.Conn
	egress    *egress
	datagram  bool
	closeOnce sync.Once
}

func (c *meterConn) Read(p []byte) (int, error) {
	allowed := c.egress.reserve(len(p))
	if c.datagram && allowed < len(p) {
		// Never truncate a datagram to fit quota: cut instead.
		if allowed > 0 {
			c.egress.settle(allowed, 0, false)
		}
		_ = c.Close()
		return 0, errQuotaExhausted
	}
	if allowed == 0 {
		_ = c.Close()
		return 0, errQuotaExhausted
	}
	n, err := c.Conn.Read(p[:allowed])
	c.egress.settle(allowed, n, false)
	return n, err
}

func (c *meterConn) Write(p []byte) (int, error) {
	allowed := c.egress.reserve(len(p))
	if c.datagram && allowed < len(p) {
		if allowed > 0 {
			c.egress.settle(allowed, 0, true)
		}
		_ = c.Close()
		return 0, errQuotaExhausted
	}
	if allowed == 0 {
		_ = c.Close()
		return 0, errQuotaExhausted
	}
	n, err := c.Conn.Write(p[:allowed])
	c.egress.settle(allowed, n, true)
	if err == nil && n < len(p) {
		// Quota truncated the chunk: report a short write so the
		// tunnel stops instead of spinning; the next reserve
		// returns 0 and cuts.
		return n, errQuotaExhausted
	}
	return n, err
}

func (c *meterConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		c.egress.manager.releaseStream(c.egress.snap().client.Email)
	})
	return err
}

// CloseWrite/CloseRead pass through so half-closes reach the origin.
func (c *meterConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *meterConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}
