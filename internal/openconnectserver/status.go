package openconnectserver

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Session is one connected client from occtl.
type Session struct {
	ID             string
	Username       string
	RemoteIP       string
	VirtualIP      string
	Device         string
	BytesIn        int64 // client -> server (RX at ocserv)
	BytesOut       int64 // server -> client (TX at ocserv)
	ConnectedSince string
	HasBytes       bool
}

// ParseUsersJSON parses `occtl --json show users` output. Field names
// have varied slightly across ocserv releases, so keys are matched
// case/space-insensitively against the known variants.
func ParseUsersJSON(out string) ([]Session, bool) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil, false
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
		// Some builds wrap the list in an object.
		var wrapped map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &wrapped); err != nil {
			return nil, false
		}
		for _, raw := range wrapped {
			if err := json.Unmarshal(raw, &rows); err == nil && len(rows) > 0 {
				break
			}
		}
		if rows == nil {
			return nil, false
		}
	}
	sessions := make([]Session, 0, len(rows))
	for _, row := range rows {
		// Exact keys first, in caller order. occtl emits both raw and
		// human variants whose normalized names collide ("RX" raw bytes
		// vs "_RX" human "25.2 MB"; "Connected at" timestamp vs
		// "_Connected at" duration). Picking between them by map order
		// made counters alternate raw/human, and the human value parsed
		// slightly higher, so the next raw poll looked like a counter
		// reset and the whole cumulative session was counted again.
		get := func(exact []string, normalized ...string) string {
			for _, key := range exact {
				if v, ok := row[key]; ok {
					if s := stringify(v); s != "" {
						return s
					}
				}
			}
			for k, v := range row {
				if strings.HasPrefix(k, "_") {
					continue // human-readable twin of a raw field
				}
				norm := normalizeKey(k)
				for _, want := range normalized {
					if norm == want {
						return stringify(v)
					}
				}
			}
			return ""
		}
		sess := Session{
			ID:             get([]string{"ID", "id"}, "id", "sessionid"),
			Username:       get([]string{"Username", "username"}, "username", "user"),
			RemoteIP:       get([]string{"Remote IP"}, "remoteip", "remote", "ip"),
			VirtualIP:      get([]string{"VPN IPv4", "IPv4"}, "vpnipv4", "ipv4", "vpnip"),
			Device:         get([]string{"Device"}, "device"),
			ConnectedSince: get([]string{"raw_connected_at", "Connected at"}, "connectedat", "connected", "connecttime", "since"),
		}
		if sess.Username == "" {
			continue
		}
		rx := get([]string{"RX"}, "rx", "bytesrx", "rxbytes", "bytesin", "received")
		tx := get([]string{"TX"}, "tx", "bytestx", "txbytes", "bytesout", "sent")
		if rx != "" || tx != "" {
			sess.BytesIn = parseBytes(rx)
			sess.BytesOut = parseBytes(tx)
			sess.HasBytes = true
		}
		sessions = append(sessions, sess)
	}
	return sessions, true
}

func normalizeKey(k string) string {
	k = strings.ToLower(k)
	k = strings.NewReplacer(" ", "", "_", "", "-", "").Replace(k)
	return k
}

func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

// parseBytes accepts plain integers and human sizes like "1.2 MB".
func parseBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	fields := strings.Fields(s)
	n, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	mult := float64(1)
	if len(fields) > 1 {
		// occtl human sizes are decimal ("25.2 MB" for 25172097 bytes);
		// only the explicit *iB forms are binary.
		switch strings.ToUpper(fields[1]) {
		case "KB":
			mult = 1000
		case "KIB":
			mult = 1024
		case "MB":
			mult = 1000 * 1000
		case "MIB":
			mult = 1024 * 1024
		case "GB":
			mult = 1000 * 1000 * 1000
		case "GIB":
			mult = 1024 * 1024 * 1024
		case "TB":
			mult = 1000 * 1000 * 1000 * 1000
		case "TIB":
			mult = 1024 * 1024 * 1024 * 1024
		}
	}
	return int64(n * mult)
}

// ParseUsersText parses the table from `occtl show users`:
//
//	ID  Username  Groupname  State  Remote IP  VPN IPv4  VPN IPv6  Device  ...
//
// Columns are whitespace separated; groupname may be empty, which shifts
// fields, so the row is anchored on the State column ("connected").
func ParseUsersText(out string) []Session {
	var sessions []Session
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] == "ID" {
			continue
		}
		stateIdx := -1
		for i, f := range fields {
			if f == "connected" || f == "authenticated" {
				stateIdx = i
				break
			}
		}
		if stateIdx < 2 || len(fields) <= stateIdx+2 {
			continue
		}
		sess := Session{
			ID:        fields[0],
			Username:  fields[1],
			RemoteIP:  fields[stateIdx+1],
			VirtualIP: fields[stateIdx+2],
		}
		if len(fields) > stateIdx+4 {
			sess.Device = fields[stateIdx+4]
		}
		sessions = append(sessions, sess)
	}
	return sessions
}

// ParseUserDetail fills byte counters from `occtl show user <name>`
// output ("RX: <bytes>" / "TX: <bytes>" style lines, possibly with
// human-readable units). Returns false when no counters were found.
func ParseUserDetail(out string, sess *Session) bool {
	found := false
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch normalizeKey(key) {
		case "rx", "bytesrx", "received":
			sess.BytesIn = parseBytes(value)
			found = true
		case "tx", "bytestx", "sent":
			sess.BytesOut = parseBytes(value)
			found = true
		case "connectedat", "connected", "connecttime":
			if sess.ConnectedSince == "" {
				sess.ConnectedSince = strings.TrimSpace(value)
			}
		}
	}
	if found {
		sess.HasBytes = true
	}
	return found
}
