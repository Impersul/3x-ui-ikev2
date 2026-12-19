package openconnectserver

import (
	"fmt"
	"strings"
)

// ServerEntry is what the client types into AnyConnect as the server:
// host alone on 443, host:port otherwise.
func ServerEntry(s Settings, port int) string {
	s = s.WithDefaults()
	if port == 443 {
		return s.ServerAddress
	}
	return fmt.Sprintf("%s:%d", s.ServerAddress, port)
}

// Instructions renders the per-client .txt export: server entry,
// username/password and exact AnyConnect/OpenConnect steps. Treat it
// as a secret, like the .ovpn profile: it embeds the password.
func Instructions(s Settings, port int, c Client) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("openconnect: invalid port %d", port)
	}
	if err := ValidateClient(c); err != nil {
		return nil, err
	}
	s = s.WithDefaults()
	entry := ServerEntry(s, port)
	var b strings.Builder
	b.WriteString("OpenConnect / Cisco AnyConnect connection\n")
	b.WriteString("========================================\n\n")
	fmt.Fprintf(&b, "Server:   %s\n", entry)
	fmt.Fprintf(&b, "Username: %s\n", c.Username)
	fmt.Fprintf(&b, "Password: %s\n\n", c.Password)
	b.WriteString("Cisco Secure Client (AnyConnect) — iOS / Android / Windows / macOS:\n")
	b.WriteString("1. Install \"Cisco Secure Client\" (formerly AnyConnect) from your app store.\n")
	b.WriteString("2. Open it, tap Connections / Add VPN Connection.\n")
	fmt.Fprintf(&b, "3. Description: anything. Server Address: %s\n", entry)
	b.WriteString("4. Save, turn the VPN on, enter the username and password above.\n")
	if s.CertMode == "auto" {
		b.WriteString("5. This server uses a panel-generated certificate, so the app will\n")
		b.WriteString("   warn about an untrusted server. In the app settings, turn OFF\n")
		b.WriteString("   \"Block connections to untrusted servers\", reconnect, and choose\n")
		b.WriteString("   Connect Anyway — only if the server address above is exactly right.\n")
	}
	b.WriteString("\nOpenConnect app / command line:\n")
	fmt.Fprintf(&b, "  openconnect %s -u %s\n", entry, c.Username)
	b.WriteString("then enter the password when asked.\n")
	return []byte(b.String()), nil
}
