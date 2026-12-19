package goose

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// Forwarder is the entry-side fixed TCP forward: listen on a user
// port and dial the fixed target through the local goose-client
// SOCKS5, so a normal client config can use Iran:2089 as address
// while traffic exits on the foreign server. TCP only, like Goose.
type Forwarder struct {
	mu       sync.Mutex
	listener net.Listener
	cancel   context.CancelFunc
	state    string
}

func (f *Forwarder) State() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state == "" {
		return "off"
	}
	return f.state
}

// Start (re)starts the forward. socksPort is the goose-client
// localhost SOCKS5; target is host:port dialed from the exit.
func (f *Forwarder) Start(listenPort, socksPort int, target string) error {
	f.Stop()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf("0.0.0.0:%d", listenPort))
	if err != nil {
		f.mu.Lock()
		f.state = "error: " + err.Error()
		f.mu.Unlock()
		return fmt.Errorf("forward listen %d: %w", listenPort, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.mu.Lock()
	f.listener, f.cancel, f.state = ln, cancel, "listening"
	f.mu.Unlock()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go proxyConn(ctx, conn, socksPort, target)
		}
	}()
	return nil
}

func (f *Forwarder) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cancel != nil {
		f.cancel()
		f.cancel = nil
	}
	if f.listener != nil {
		_ = f.listener.Close()
		f.listener = nil
	}
	f.state = "off"
}

func proxyConn(ctx context.Context, client net.Conn, socksPort int, target string) {
	defer func() { _ = client.Close() }()
	upstream, err := SocksDial(ctx, socksPort, target)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// SocksDial opens a TCP connection to target (host:port) through the
// localhost SOCKS5 at socksPort. Hostnames are sent as domain names
// so DNS resolves on the exit, never locally.
func SocksDial(ctx context.Context, socksPort int, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !validPort(port) {
		return nil, fmt.Errorf("bad target port %q", portStr)
	}
	d := net.Dialer{Timeout: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", socksPort))
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || buf[0] != 0x05 || buf[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("SOCKS5 greeting rejected")
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("target hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed (reply %d)", head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			_ = conn.Close()
			return nil, err
		}
		addrLen = int(lenBuf[0])
	default:
		_ = conn.Close()
		return nil, errors.New("SOCKS5 bad reply address type")
	}
	if _, err := io.ReadFull(conn, make([]byte, addrLen+2)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
