package strongswan

import (
	"fmt"
	"sort"
	"strings"
)

// CertFiles names the PEM files swanctl loads from its standard dirs.
type CertFiles struct {
	ServerCert string // file name under x509/
	ServerKey  string // file name under private/
	CACert     string // file name under x509ca/
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func quoteSecret(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// RenderSwanctl renders the conf.d fragment for the single IKEv2 inbound.
func RenderSwanctl(s Settings, clients []Client, certs CertFiles) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	s = s.WithDefaults()
	sorted := append([]Client(nil), clients...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Username < sorted[j].Username })
	seen := map[string]bool{}
	for _, c := range sorted {
		if err := ValidateClient(c); err != nil {
			return "", err
		}
		if seen[c.Username] {
			return "", fmt.Errorf("ikev2: duplicate username %q", c.Username)
		}
		seen[c.Username] = true
	}

	localTS := "0.0.0.0/0"
	if s.TunnelMode == "split" {
		localTS = strings.Join(s.SplitNetworks, ",")
	}

	var b strings.Builder
	b.WriteString("# Managed by 3x-ui — do not edit, regenerated from the IKEv2 inbound.\n")
	b.WriteString("connections {\n")
	b.WriteString("    ikev2 {\n")
	b.WriteString("        version = 2\n")
	fmt.Fprintf(&b, "        local_addrs = %s\n", s.ListenAddress)
	b.WriteString("        remote_addrs = %any\n")
	fmt.Fprintf(&b, "        proposals = %s\n", strings.ToLower(s.IKEProposals))
	fmt.Fprintf(&b, "        fragmentation = %s\n", yesNo(boolOr(s.Fragmentation, true)))
	fmt.Fprintf(&b, "        mobike = %s\n", yesNo(boolOr(s.MOBIKE, true)))
	fmt.Fprintf(&b, "        encap = %s\n", yesNo(boolOr(s.ForceUDPEncap, true)))
	fmt.Fprintf(&b, "        dpd_delay = %s\n", s.DPDDelay)
	fmt.Fprintf(&b, "        dpd_timeout = %s\n", s.DPDTimeout)
	fmt.Fprintf(&b, "        rekey_time = %s\n", s.IKERekeyTime)
	b.WriteString("        send_cert = always\n")
	b.WriteString("        send_certreq = yes\n")
	// Session cap is enforced by the panel job; strongSwan must not
	// replace a user's other device sessions on its own.
	b.WriteString("        unique = never\n")
	b.WriteString("        pools = ikev2-pool\n")
	b.WriteString("        local {\n")
	b.WriteString("            auth = pubkey\n")
	fmt.Fprintf(&b, "            certs = %s\n", certs.ServerCert)
	fmt.Fprintf(&b, "            id = %s\n", s.ServerAddress)
	b.WriteString("        }\n")
	b.WriteString("        remote {\n")
	fmt.Fprintf(&b, "            auth = %s\n", s.EAPMethod)
	b.WriteString("            eap_id = %any\n")
	b.WriteString("        }\n")
	b.WriteString("        children {\n")
	b.WriteString("            net {\n")
	fmt.Fprintf(&b, "                local_ts = %s\n", localTS)
	fmt.Fprintf(&b, "                esp_proposals = %s\n", strings.ToLower(s.ESPProposals))
	fmt.Fprintf(&b, "                rekey_time = %s\n", s.ChildRekeyTime)
	b.WriteString("                dpd_action = clear\n")
	b.WriteString("                start_action = none\n")
	b.WriteString("            }\n")
	b.WriteString("        }\n")
	b.WriteString("    }\n")
	b.WriteString("}\n\n")

	b.WriteString("pools {\n")
	b.WriteString("    ikev2-pool {\n")
	fmt.Fprintf(&b, "        addrs = %s\n", s.PoolCIDR)
	fmt.Fprintf(&b, "        dns = %s\n", strings.Join(s.DNSServers, ", "))
	b.WriteString("    }\n")
	b.WriteString("}\n\n")

	b.WriteString("secrets {\n")
	for _, c := range sorted {
		fmt.Fprintf(&b, "    eap-%s {\n", c.Username)
		fmt.Fprintf(&b, "        id = %s\n", c.Username)
		fmt.Fprintf(&b, "        secret = %s\n", quoteSecret(c.Password))
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}
