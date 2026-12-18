package openvpnserver

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Profile renders one client's .ovpn file with the CA, tls-crypt key and
// username/password embedded. Treat it as a secret, like the ikev2
// .mobileconfig: anyone holding it can connect as that client.
func Profile(s Settings, port int, c Client, caPEM []byte, tlsCryptKey string) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("openvpn: invalid port %d", port)
	}
	if err := ValidateClient(c); err != nil {
		return nil, err
	}
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("openvpn: CA certificate is not PEM")
	}
	if !ValidTLSCryptKey(tlsCryptKey) {
		return nil, errors.New("openvpn: tls-crypt key is malformed")
	}
	s = s.WithDefaults()
	proto := "tcp-client"
	if s.Transport == "udp" {
		proto = "udp"
	}

	var b strings.Builder
	b.WriteString("client\n")
	b.WriteString("dev tun\n")
	fmt.Fprintf(&b, "proto %s\n", proto)
	fmt.Fprintf(&b, "remote %s %d\n", s.ServerAddress, port)
	b.WriteString("resolv-retry infinite\n")
	b.WriteString("nobind\n")
	b.WriteString("persist-key\n")
	b.WriteString("persist-tun\n")
	b.WriteString("remote-cert-tls server\n")
	fmt.Fprintf(&b, "data-ciphers %s\n", dataCiphers(s.Cipher))
	fmt.Fprintf(&b, "data-ciphers-fallback %s\n", s.Cipher)
	fmt.Fprintf(&b, "auth %s\n", s.AuthDigest)
	b.WriteString("auth-user-pass\n")
	b.WriteString("verb 3\n")
	b.WriteString("<ca>\n")
	b.Write(caPEM)
	if !strings.HasSuffix(string(caPEM), "\n") {
		b.WriteString("\n")
	}
	b.WriteString("</ca>\n")
	b.WriteString("<tls-crypt>\n")
	b.WriteString(strings.TrimSpace(tlsCryptKey) + "\n")
	b.WriteString("</tls-crypt>\n")
	b.WriteString("<auth-user-pass>\n")
	b.WriteString(c.Username + "\n")
	b.WriteString(c.Password + "\n")
	b.WriteString("</auth-user-pass>\n")
	return []byte(b.String()), nil
}
