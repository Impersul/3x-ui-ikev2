package openvpnserver

import (
	"strconv"
	"strings"
)

// Session is one connected client from the OpenVPN status file.
type Session struct {
	Username       string
	RealAddress    string // ip:port as the daemon sees it; management kill target
	VirtualIP      string
	BytesIn        int64 // client -> server (Bytes Received)
	BytesOut       int64 // server -> client (Bytes Sent)
	ConnectedSince string
}

// ParseStatus extracts sessions from an OpenVPN status file. Both the
// default v1 layout ("Common Name,Real Address,..." table) and the
// CLIENT_LIST-prefixed v2/v3 layout are understood.
func ParseStatus(out string) []Session {
	var sessions []Session
	virtualByReal := map[string]string{}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "OpenVPN CLIENT LIST" || strings.HasPrefix(line, "CLIENT_LIST,"):
			if strings.HasPrefix(line, "CLIENT_LIST,") {
				if sess, ok := parseClientListLine(line); ok {
					sessions = append(sessions, sess)
				}
			}
			section = "clients"
			continue
		case line == "ROUTING TABLE":
			section = "routing"
			continue
		case line == "GLOBAL STATS" || line == "END":
			section = ""
			continue
		case strings.HasPrefix(line, "Updated,") || strings.HasPrefix(line, "TITLE,") ||
			strings.HasPrefix(line, "TIME,") || strings.HasPrefix(line, "HEADER,") ||
			strings.HasPrefix(line, "GLOBAL_STATS,") || strings.HasPrefix(line, "ROUTING_TABLE,"):
			if strings.HasPrefix(line, "ROUTING_TABLE,") {
				// v2/v3: ROUTING_TABLE,virtual,common,real,lastref
				fields := strings.Split(line, ",")
				if len(fields) >= 4 {
					virtualByReal[fields[3]] = fields[1]
				}
			}
			continue
		}
		fields := strings.Split(line, ",")
		switch section {
		case "clients":
			// Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since
			if len(fields) < 5 || fields[0] == "Common Name" || fields[0] == "" {
				continue
			}
			in, _ := strconv.ParseInt(fields[2], 10, 64)
			sent, _ := strconv.ParseInt(fields[3], 10, 64)
			sessions = append(sessions, Session{
				Username: fields[0], RealAddress: fields[1],
				BytesIn: in, BytesOut: sent,
				ConnectedSince: strings.Join(fields[4:], ","),
			})
		case "routing":
			// Virtual Address,Common Name,Real Address,Last Ref
			if len(fields) < 3 || fields[0] == "Virtual Address" {
				continue
			}
			virtualByReal[fields[2]] = fields[0]
		}
	}
	for i := range sessions {
		if virtual, ok := virtualByReal[sessions[i].RealAddress]; ok {
			sessions[i].VirtualIP = virtual
		}
	}
	return sessions
}

func parseClientListLine(line string) (Session, bool) {
	// CLIENT_LIST,common,real,virtual,virtual6,bytesRecv,bytesSent,since,...
	fields := strings.Split(line, ",")
	if len(fields) < 8 || fields[1] == "" {
		return Session{}, false
	}
	in, _ := strconv.ParseInt(fields[5], 10, 64)
	sent, _ := strconv.ParseInt(fields[6], 10, 64)
	return Session{
		Username: fields[1], RealAddress: fields[2], VirtualIP: fields[3],
		BytesIn: in, BytesOut: sent, ConnectedSince: fields[7],
	}, true
}
