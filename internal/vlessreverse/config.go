package vlessreverse

import "encoding/json"

// StreamSettings JSON for entry inbounds (TLS always).
func (s *Spec) StreamSettings(sni string) string {
	stream := map[string]any{
		"network":  s.Transport,
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName": sni,
			"certificates": []map[string]any{
				{"certificateFile": s.CertFile, "keyFile": s.KeyFile},
			},
		},
	}
	switch s.Transport {
	case "ws":
		stream["wsSettings"] = map[string]any{"path": s.Path, "host": s.UserHost}
	case "xhttp":
		stream["xhttpSettings"] = map[string]any{
			"path": s.Path, "host": s.UserHost, "mode": "packet-up",
		}
	}
	raw, _ := json.Marshal(stream)
	return string(raw)
}

// ReverseInboundSettings: client carries reverse tag (portal).
func (s *Spec) ReverseInboundSettings(sec *Secret) string {
	raw, _ := json.Marshal(map[string]any{
		"clients": []map[string]any{{
			"id": sec.ReverseUUID, "email": s.ReverseClientEmail(),
			"enable": true, "reverse": map[string]any{"tag": s.ReverseTag},
		}},
		"decryption": "none",
	})
	return string(raw)
}

func (s *Spec) UserInboundSettings(sec *Secret) string {
	raw, _ := json.Marshal(map[string]any{
		"clients": []map[string]any{{
			"id": sec.UserUUID, "email": s.UserClientEmail(), "enable": true,
		}},
		"decryption": "none",
	})
	return string(raw)
}

// OutboundJSON is exit bridge VLESS outbound, simplified style
// (xray-core rejects vnext users reverse; settings.reverse required).
func (s *Spec) OutboundJSON(sec *Secret) map[string]any {
	stream := map[string]any{
		"network":  s.Transport,
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName": s.ReverseSNI, "fingerprint": "chrome",
		},
	}
	switch s.Transport {
	case "ws":
		stream["wsSettings"] = map[string]any{"path": s.Path, "host": s.UserHost}
	case "xhttp":
		stream["xhttpSettings"] = map[string]any{
			"path": s.Path, "host": s.UserHost, "mode": "packet-up",
		}
	}
	return map[string]any{
		"tag":      s.OutboundTag(),
		"protocol": "vless",
		"settings": map[string]any{
			"address":    s.ReverseAddress,
			"port":       s.ReversePort,
			"id":         sec.ReverseUUID,
			"encryption": "none",
			"reverse":    map[string]any{"tag": s.ReverseTag, "sniffing": map[string]any{}},
		},
		"streamSettings": stream,
	}
}

// ExitRoutingRule sends reverse-arriving traffic to direct outbound.
func (s *Spec) ExitRoutingRule() map[string]any {
	return map[string]any{
		"type":        "field",
		"inboundTag":  []string{s.ReverseTag},
		"outboundTag": "direct",
	}
}

// RoutingRule routes user inbound to reverse outbound handler.
func (s *Spec) RoutingRule() map[string]any {
	return map[string]any{
		"type":        "field",
		"inboundTag":  []string{s.UserInboundTag()},
		"outboundTag": s.ReverseTag,
	}
}

// UpsertOutbound replaces owned outbound (by tag) in template map,
// preserving all other outbounds. Returns changed template.
func UpsertOutbound(tpl map[string]any, outbound map[string]any) map[string]any {
	tag, _ := outbound["tag"].(string)
	var kept []any
	if arr, ok := tpl["outbounds"].([]any); ok {
		for _, o := range arr {
			if m, ok := o.(map[string]any); ok && m["tag"] == tag {
				continue
			}
			kept = append(kept, o)
		}
	}
	tpl["outbounds"] = append(kept, outbound)
	return tpl
}

func RemoveOutbound(tpl map[string]any, tag string) map[string]any {
	var kept []any
	if arr, ok := tpl["outbounds"].([]any); ok {
		for _, o := range arr {
			if m, ok := o.(map[string]any); ok && m["tag"] == tag {
				continue
			}
			kept = append(kept, o)
		}
	}
	tpl["outbounds"] = kept
	return tpl
}

// UpsertRoutingRule inserts owned rule at front (before direct/default),
// replacing any previous owned rule for same user inbound tag.
func UpsertRoutingRule(tpl map[string]any, rule map[string]any) map[string]any {
	routing, _ := tpl["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
	}
	userTag := ""
	if tags, ok := rule["inboundTag"].([]string); ok && len(tags) > 0 {
		userTag = tags[0]
	}
	var kept []any
	if arr, ok := routing["rules"].([]any); ok {
		for _, r := range arr {
			if isOwnedRule(r, userTag) {
				continue
			}
			kept = append(kept, r)
		}
	}
	routing["rules"] = append([]any{rule}, kept...)
	tpl["routing"] = routing
	return tpl
}

func RemoveRoutingRule(tpl map[string]any, userTag string) map[string]any {
	routing, _ := tpl["routing"].(map[string]any)
	if routing == nil {
		return tpl
	}
	var kept []any
	if arr, ok := routing["rules"].([]any); ok {
		for _, r := range arr {
			if isOwnedRule(r, userTag) {
				continue
			}
			kept = append(kept, r)
		}
	}
	routing["rules"] = kept
	tpl["routing"] = routing
	return tpl
}

func isOwnedRule(r any, userTag string) bool {
	m, ok := r.(map[string]any)
	if !ok || userTag == "" {
		return false
	}
	switch tags := m["inboundTag"].(type) {
	case []any:
		for _, t := range tags {
			if t == userTag {
				return true
			}
		}
	case []string:
		for _, t := range tags {
			if t == userTag {
				return true
			}
		}
	}
	return false
}
