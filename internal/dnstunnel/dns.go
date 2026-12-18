package dnstunnel

import (
	"encoding/binary"
	"strings"
)

// Minimal DNS wire helpers for the port-53 demux. Deliberately generic
// (no engine names): a future sibling DNS-tunnel inbound (CottenDNS,
// MasterDNS) can route by zone suffix through the same parser and
// control-answer builder, handing payload queries to its own engine.

const (
	dnsTypeA    = 1
	dnsTypeNS   = 2
	dnsTypeSOA  = 6
	dnsTypeTXT  = 16
	dnsTypeAAAA = 28
	dnsClassIN  = 1

	rcodeOK      = 0
	rcodeRefused = 5
)

// dnsQuestion is the parsed first question of a DNS message.
type dnsQuestion struct {
	id     uint16
	rd     bool // recursion-desired flag, echoed in answers
	qname  string
	qtype  uint16
	qclass uint16
	// questionEnd is the offset just past the question section, so an
	// answer can copy the question verbatim.
	questionEnd int
}

// parseDNSQuestion parses header + first question. ok=false for
// anything malformed or not a standard single-question query; the
// demux drops those silently (no amplification of garbage).
func parseDNSQuestion(msg []byte) (dnsQuestion, bool) {
	if len(msg) < 12 {
		return dnsQuestion{}, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 { // QR set: this is a response, not a query
		return dnsQuestion{}, false
	}
	if flags&0x7800 != 0 { // opcode must be standard query
		return dnsQuestion{}, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return dnsQuestion{}, false
	}
	name, off, ok := parseDNSName(msg, 12)
	if !ok || off+4 > len(msg) {
		return dnsQuestion{}, false
	}
	return dnsQuestion{
		id:          binary.BigEndian.Uint16(msg[0:2]),
		rd:          flags&0x0100 != 0,
		qname:       name,
		qtype:       binary.BigEndian.Uint16(msg[off : off+2]),
		qclass:      binary.BigEndian.Uint16(msg[off+2 : off+4]),
		questionEnd: off + 4,
	}, true
}

// parseDNSName reads an uncompressed label sequence (queries must not
// use compression pointers in the question). Returns the lower-cased
// dotted name and the offset past the root label.
func parseDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l > 63 || off+l > len(msg) {
			return "", 0, false
		}
		total += l + 1
		if total > 255 {
			return "", 0, false
		}
		labels = append(labels, strings.ToLower(string(msg[off:off+l])))
		off += l
	}
	return strings.Join(labels, "."), off, true
}

// labelBeforeZone extracts the single label immediately left of zone
// in qname: for qname "a.b.<label>.<zone>" it returns "<label>". This
// is the demux key: tunnel payload labels sit left of it, the account
// label is adjacent to the base zone. ok=false when qname is the zone
// itself or outside it.
func labelBeforeZone(qname, zone string) (string, bool) {
	if qname == zone || !strings.HasSuffix(qname, "."+zone) {
		return "", false
	}
	rest := strings.TrimSuffix(qname, "."+zone)
	if i := strings.LastIndexByte(rest, '.'); i >= 0 {
		rest = rest[i+1:]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}

func appendDNSName(dst []byte, name string) []byte {
	for _, label := range strings.Split(normalizeDNSName(name), ".") {
		if label == "" {
			continue
		}
		dst = append(dst, byte(len(label)))
		dst = append(dst, label...)
	}
	return append(dst, 0)
}

// dnsAnswer builds a response echoing the question, with the given
// rcode and answer records (each already wire-encoded with a
// compression pointer to the question name). Authoritative bit set:
// this listener is the authority for its zones.
func dnsAnswer(msg []byte, q dnsQuestion, rcode byte, answers [][]byte) []byte {
	return dnsAnswerSections(msg, q, rcode, answers, nil)
}

// dnsAnswerSections is dnsAnswer with an authority section (SOA for
// NODATA answers, mirroring WhiteDNS dnsControl).
func dnsAnswerSections(msg []byte, q dnsQuestion, rcode byte, answers, authority [][]byte) []byte {
	out := make([]byte, 0, 512)
	out = binary.BigEndian.AppendUint16(out, q.id)
	flags := uint16(0x8400) // QR + AA
	if q.rd {
		flags |= 0x0100
	}
	flags |= uint16(rcode)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, uint16(len(answers)))
	out = binary.BigEndian.AppendUint16(out, uint16(len(authority)))
	out = binary.BigEndian.AppendUint16(out, 0)
	out = append(out, msg[12:q.questionEnd]...)
	for _, a := range answers {
		out = append(out, a...)
	}
	for _, a := range authority {
		out = append(out, a...)
	}
	return out
}

// soaRecord builds the zone SOA owned by owner (apex pointer when
// owner is empty, explicit name otherwise — NODATA authority for
// names under the zone must name the zone, not the queried name).
func soaRecord(owner, baseZone, nameserverHost string) []byte {
	rdata := appendDNSName(nil, nameserverHost)
	rdata = appendDNSName(rdata, "hostmaster."+baseZone)
	// serial, refresh, retry, expire, minimum
	for _, v := range []uint32{1, 300, 60, 3600, 30} {
		rdata = binary.BigEndian.AppendUint32(rdata, v)
	}
	if owner == "" {
		return dnsRecord(dnsTypeSOA, 30, rdata)
	}
	out := appendDNSName(nil, owner)
	out = binary.BigEndian.AppendUint16(out, dnsTypeSOA)
	out = binary.BigEndian.AppendUint16(out, dnsClassIN)
	out = binary.BigEndian.AppendUint32(out, 30)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

// nodataAnswer is the in-zone negative answer: NOERROR, no answers,
// SOA in authority. REFUSED/NXDOMAIN inside our own zone makes
// resolvers mark this server lame for every account (WhiteDNS
// dnsControl behavior, mirrored deliberately).
func nodataAnswer(msg []byte, q dnsQuestion, baseZone, nameserverHost string) []byte {
	owner := baseZone
	if q.qname == baseZone {
		owner = ""
	}
	return dnsAnswerSections(msg, q, rcodeOK, nil, [][]byte{soaRecord(owner, baseZone, nameserverHost)})
}

func dnsRecord(qtype uint16, ttl uint32, rdata []byte) []byte {
	out := []byte{0xC0, 0x0C} // name = pointer to question
	out = binary.BigEndian.AppendUint16(out, qtype)
	out = binary.BigEndian.AppendUint16(out, dnsClassIN)
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

// controlAnswer answers the non-tunnel queries a delegated zone must
// serve, mirroring WhiteDNS dnsControl: NS and SOA only at the zone
// apex, NODATA+SOA authority for everything else inside the zone
// (including NS/SOA below the apex and other types at the apex / NS
// host — the NS host address lives in the parent zone / glue, we do
// not invent one). Returns nil outside the zone.
func controlAnswer(msg []byte, q dnsQuestion, baseZone, nameserverHost string) []byte {
	apex := q.qname == baseZone
	nsHost := q.qname == nameserverHost
	under := strings.HasSuffix(q.qname, "."+baseZone)
	if !apex && !nsHost && !under {
		return nil
	}
	switch {
	case apex && q.qtype == dnsTypeNS:
		return dnsAnswer(msg, q, rcodeOK, [][]byte{dnsRecord(dnsTypeNS, 30, appendDNSName(nil, nameserverHost))})
	case apex && q.qtype == dnsTypeSOA:
		return dnsAnswer(msg, q, rcodeOK, [][]byte{soaRecord("", baseZone, nameserverHost)})
	case q.qtype == dnsTypeNS || q.qtype == dnsTypeSOA || apex || nsHost:
		return nodataAnswer(msg, q, baseZone, nameserverHost)
	}
	return nil
}
