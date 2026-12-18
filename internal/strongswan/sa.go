package strongswan

import (
	"regexp"
	"strconv"
	"strings"
)

// Session is one established IKE SA with its CHILD traffic counters.
type Session struct {
	IKEID    int
	Username string
	RemoteIP string
	BytesIn  int64 // client -> server, as strongSwan reports bytes_i
	BytesOut int64 // server -> client, as strongSwan reports bytes_o
}

var (
	ikeLineRe    = regexp.MustCompile(`^ikev2: #(\d+), ([A-Z_]+),`)
	remoteLineRe = regexp.MustCompile(`^\s+remote '([^']*)' @ ([0-9a-fA-F.:]+)\[\d+\](?: EAP: '([^']*)')?`)
	trafficRe    = regexp.MustCompile(`(\d+) bytes_i .*?(\d+) bytes_o`)
)

// ParseSessions extracts established ikev2 sessions from swanctl --list-sas.
func ParseSessions(out string) []Session {
	var sessions []Session
	var cur *Session
	flush := func() {
		if cur != nil && cur.Username != "" {
			sessions = append(sessions, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(out, "\n") {
		if m := ikeLineRe.FindStringSubmatch(line); m != nil {
			flush()
			if m[2] != "ESTABLISHED" {
				continue
			}
			id, _ := strconv.Atoi(m[1])
			cur = &Session{IKEID: id}
			continue
		}
		if cur == nil {
			continue
		}
		if m := remoteLineRe.FindStringSubmatch(line); m != nil {
			cur.Username = m[1]
			if m[3] != "" {
				cur.Username = m[3]
			}
			cur.RemoteIP = m[2]
			continue
		}
		if m := trafficRe.FindStringSubmatch(line); m != nil {
			in, _ := strconv.ParseInt(m[1], 10, 64)
			outBytes, _ := strconv.ParseInt(m[2], 10, 64)
			cur.BytesIn += in
			cur.BytesOut += outBytes
		}
	}
	flush()
	return sessions
}
