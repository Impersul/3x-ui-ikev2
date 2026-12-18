package strongswan

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var identCleanRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;",
	)
	return r.Replace(s)
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("strongswan: crypto/rand read failed: %w", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// MobileConfig renders a native iOS/macOS IKEv2 profile for one client.
// The profile embeds the CA and the client password: treat it as a secret.
func MobileConfig(displayName string, s Settings, c Client, caPEM []byte) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateClient(c); err != nil {
		return nil, err
	}
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("ikev2: CA certificate is not PEM")
	}
	if displayName == "" {
		displayName = c.Username
	}
	ident := identCleanRe.ReplaceAllString(displayName, "-")
	base := "com.3x-ui.ikev2." + ident
	caB64 := base64.StdEncoding.EncodeToString(block.Bytes)

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	fmt.Fprintf(&b, "  <key>PayloadType</key>\n  <string>Configuration</string>\n")
	b.WriteString("  <key>PayloadVersion</key>\n  <integer>1</integer>\n")
	fmt.Fprintf(&b, "  <key>PayloadIdentifier</key>\n  <string>%s</string>\n", xmlEscape(base))
	fmt.Fprintf(&b, "  <key>PayloadUUID</key>\n  <string>%s</string>\n", newUUID())
	fmt.Fprintf(&b, "  <key>PayloadDisplayName</key>\n  <string>%s</string>\n", xmlEscape(displayName))
	b.WriteString("  <key>PayloadContent</key>\n  <array>\n    <dict>\n")
	b.WriteString("      <key>PayloadType</key>\n      <string>com.apple.vpn.managed</string>\n")
	b.WriteString("      <key>PayloadVersion</key>\n      <integer>1</integer>\n")
	fmt.Fprintf(&b, "      <key>PayloadIdentifier</key>\n      <string>%s.vpn</string>\n", xmlEscape(base))
	fmt.Fprintf(&b, "      <key>PayloadUUID</key>\n      <string>%s</string>\n", newUUID())
	fmt.Fprintf(&b, "      <key>PayloadDisplayName</key>\n      <string>%s</string>\n", xmlEscape(displayName))
	fmt.Fprintf(&b, "      <key>UserDefinedName</key>\n      <string>%s</string>\n", xmlEscape(displayName))
	b.WriteString("      <key>VPNType</key>\n      <string>IKEv2</string>\n")
	b.WriteString("      <key>IKEv2</key>\n      <dict>\n")
	fmt.Fprintf(&b, "        <key>RemoteAddress</key>\n        <string>%s</string>\n", xmlEscape(s.ServerAddress))
	fmt.Fprintf(&b, "        <key>RemoteIdentifier</key>\n        <string>%s</string>\n", xmlEscape(s.ServerAddress))
	fmt.Fprintf(&b, "        <key>LocalIdentifier</key>\n        <string>%s</string>\n", xmlEscape(c.Username))
	fmt.Fprintf(&b, "        <key>AuthName</key>\n        <string>%s</string>\n", xmlEscape(c.Username))
	fmt.Fprintf(&b, "        <key>AuthPassword</key>\n        <string>%s</string>\n", xmlEscape(c.Password))
	b.WriteString("        <key>AuthenticationMethod</key>\n        <string>None</string>\n")
	b.WriteString("        <key>ExtendedAuthEnabled</key>\n        <integer>1</integer>\n")
	b.WriteString("        <key>ServerCertificateIssuerCommonName</key>\n        <string></string>\n")
	b.WriteString("        <key>DeadPeerDetectionRate</key>\n        <string>High</string>\n")
	b.WriteString("        <key>DisableMOBIKE</key>\n        <integer>0</integer>\n")
	b.WriteString("        <key>DisableRedirect</key>\n        <integer>0</integer>\n")
	b.WriteString("        <key>EnablePFS</key>\n        <integer>1</integer>\n")
	b.WriteString("        <key>EnableRevocationCheck</key>\n        <integer>0</integer>\n")
	b.WriteString("        <key>MTU</key>\n        <integer>1280</integer>\n")
	b.WriteString("        <key>NATKeepAliveInterval</key>\n        <integer>20</integer>\n")
	b.WriteString("        <key>IncludeAllNetworks</key>\n        <integer>1</integer>\n")
	b.WriteString("        <key>UseConfigurationAttributeInternalIPSubnet</key>\n        <integer>0</integer>\n")
	for _, key := range []string{"IKESecurityAssociationParameters", "ChildSecurityAssociationParameters"} {
		fmt.Fprintf(&b, "        <key>%s</key>\n        <dict>\n", key)
		b.WriteString("          <key>EncryptionAlgorithm</key>\n          <string>AES-256</string>\n")
		b.WriteString("          <key>IntegrityAlgorithm</key>\n          <string>SHA2-256</string>\n")
		b.WriteString("          <key>DiffieHellmanGroup</key>\n          <integer>14</integer>\n")
		b.WriteString("        </dict>\n")
	}
	b.WriteString("      </dict>\n    </dict>\n")
	b.WriteString("    <dict>\n")
	b.WriteString("      <key>PayloadType</key>\n      <string>com.apple.security.root</string>\n")
	b.WriteString("      <key>PayloadVersion</key>\n      <integer>1</integer>\n")
	fmt.Fprintf(&b, "      <key>PayloadIdentifier</key>\n      <string>%s.ca</string>\n", xmlEscape(base))
	fmt.Fprintf(&b, "      <key>PayloadUUID</key>\n      <string>%s</string>\n", newUUID())
	fmt.Fprintf(&b, "      <key>PayloadDisplayName</key>\n      <string>%s CA</string>\n", xmlEscape(displayName))
	b.WriteString("      <key>PayloadCertificateFileName</key>\n      <string>ca.pem</string>\n")
	fmt.Fprintf(&b, "      <key>PayloadContent</key>\n      <data>%s</data>\n", caB64)
	b.WriteString("    </dict>\n  </array>\n</dict>\n</plist>\n")
	return []byte(b.String()), nil
}
