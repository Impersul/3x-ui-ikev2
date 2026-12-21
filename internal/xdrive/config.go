package xdrive

import "encoding/json"

// xdriveSettings is the shared stream block. Secrets order is fixed:
// [clientId, clientSecret, refreshToken]. xmux is client-only.
func (s *Spec) xdriveSettings(sec *Secret, client bool) map[string]any {
	xd := map[string]any{
		"service":       "google-drive",
		"remoteFolder":  s.FolderID,
		"secrets":       []string{sec.ClientID, sec.ClientSecret, sec.RefreshToken},
		"eagerWindowMs": s.EagerWindowMs,
	}
	if client && len(s.Xmux) > 0 {
		xd["xmux"] = s.Xmux
	}
	return xd
}

// ExitInboundSettings: one VLESS client, no flow, decryption pair half.
func (s *Spec) ExitInboundSettings(sec *Secret) string {
	raw, _ := json.Marshal(map[string]any{
		"clients": []map[string]any{{
			"id": sec.UUID, "email": s.ClientEmail(), "enable": true,
		}},
		"decryption": sec.Decryption,
	})
	return string(raw)
}

// ExitStreamSettings matches the guide / golden fixture: only network
// + xdriveSettings, no security key, no xmux on the server side.
func (s *Spec) ExitStreamSettings(sec *Secret) string {
	raw, _ := json.Marshal(map[string]any{
		"network":        "xdrive",
		"xdriveSettings": s.xdriveSettings(sec, false),
	})
	return string(raw)
}

// EntryOutboundJSON is the entry (Iran) VLESS outbound over XDRIVE:
// TLS to address:443 with the chosen ALPN, encryption pair half, mux
// enabled with concurrency 128, no flow.
func (s *Spec) EntryOutboundJSON(sec *Secret) map[string]any {
	return s.outboundJSON(sec, s.OutboundTag())
}

func (s *Spec) outboundJSON(sec *Secret, tag string) map[string]any {
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"address":    s.Address,
			"port":       443,
			"id":         sec.UUID,
			"encryption": sec.Encryption,
		},
		"streamSettings": map[string]any{
			"network":  "xdrive",
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName":  s.ServerName,
				"alpn":        []string{s.ALPN},
				"fingerprint": "chrome",
			},
			"xdriveSettings": s.xdriveSettings(sec, true),
		},
		"mux": map[string]any{"enabled": true, "concurrency": 128},
	}
}

// ForwardInboundSettings is the panel tunnel (dokodemo-door) inbound
// shape: rewriteAddress/rewritePort/allowedNetwork/followRedirect.
func (s *Spec) ForwardInboundSettings() string {
	raw, _ := json.Marshal(map[string]any{
		"rewriteAddress": s.TargetHost,
		"rewritePort":    s.TargetPort,
		"allowedNetwork": "tcp",
		"followRedirect": false,
	})
	return string(raw)
}

func (s *Spec) ForwardStreamSettings() string {
	return `{"network":"tcp","security":"none"}`
}

// EntryRoutingRule routes the forward inbound to the xdrive outbound.
func (s *Spec) EntryRoutingRule() map[string]any {
	return map[string]any{
		"type":        "field",
		"inboundTag":  []string{s.ForwardInboundTag()},
		"outboundTag": s.OutboundTag(),
	}
}

// ExitRoutingRule sends xdrive-arriving traffic to direct.
func (s *Spec) ExitRoutingRule() map[string]any {
	return map[string]any{
		"type":        "field",
		"inboundTag":  []string{s.ExitInboundTag()},
		"outboundTag": "direct",
	}
}

// ClientConfig is the standalone PC/Android Xray config from the
// guide: SOCKS inbound + the entry outbound. Secret: contains the
// Google credentials and encryption pair.
func (s *Spec) ClientConfig(sec *Secret, socksPort int) map[string]any {
	if socksPort == 0 {
		socksPort = DefaultSocksPort
	}
	return map[string]any{
		"version": map[string]any{"min": MinXrayVersion},
		"log":     map[string]any{"loglevel": "warning"},
		"inbounds": []map[string]any{{
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]any{"udp": true},
		}},
		"outbounds": []map[string]any{s.outboundJSON(sec, "xdrive")},
	}
}

func (s *Spec) ClientConfigJSON(sec *Secret, socksPort int) (string, error) {
	raw, err := json.MarshalIndent(s.ClientConfig(sec, socksPort), "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw) + "\n", nil
}
