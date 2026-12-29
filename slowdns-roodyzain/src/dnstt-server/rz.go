package main

// ROODYZAIN combined SlowDNS: one process, one UDP socket, several
// tunnel domains. HC (TXT/NULL/DNSKEY/SVCB/HTTPS), 1FTunnel
// (TXT/NULL/A/AAAA/NS/CNAME/MX/SRV/DNSKEY/SVCB/HTTPS) and a raw UDP
// forwarder for the Xray DNSTT transport (DeemXray) share port 53;
// packets are demultiplexed by QNAME suffix, longest match first.

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

const (
	rrA      = 1
	rrNS     = 2
	rrMD     = 3
	rrMF     = 4
	rrCNAME  = 5
	rrSOA    = 6
	rrMR     = 9
	rrNULL   = 10
	rrPTR    = 12
	rrMINFO  = 14
	rrMX     = 15
	rrTXT    = 16
	rrAAAA   = 28
	rrSRV    = 33
	rrDNSKEY = 48
	rrSVCB   = 64
	rrHTTPS  = 65
	rrCAA    = 257
	// MaxDNS "tech" qtypes (tech1-tech15 in the app) plus the
	// other types its rrPayload decoder accepts. Mode max runs
	// many sessions at once, most of them on these types; when
	// they were not accepted here every poll got NXDOMAIN and
	// the app never connected (noob, 30 Dec 2026: ~115k polls,
	// handshake only after ~90 s, no stream ever opened).
	rrTech22     = 22
	rrSIG        = 24
	rrKEY        = 25
	rrLOC        = 29
	rrEID        = 31
	rrNIMLOC     = 32
	rrATMA       = 34
	rrCERT       = 37
	rrAPL        = 42
	rrDS         = 43
	rrSSHFP      = 44
	rrTLSA       = 52
	rrSMIMEA     = 53
	rrOPENPGPKEY = 61
	rrSPF        = 99
	rrURI        = 256
)

// modeQTypeAllowed reports whether a handler mode accepts qtype.
// This is on the per-query hot path: a switch, not a freshly
// allocated map per query (27 Dec 2026 CPU fix; a flood-polling
// client sends >1000 queries/s and every allocation feeds GC).
func modeQTypeAllowed(mode string, qtype uint16) bool {
	switch mode {
	case "hc", "auto":
		switch qtype {
		case rrTXT, rrNULL, rrDNSKEY, rrSVCB, rrHTTPS:
			return true
		}
	case "1": // HC TXT
		return qtype == rrTXT
	case "2": // HC NULL
		return qtype == rrNULL
	case "4": // HC FT (DNSKEY)
		return qtype == rrDNSKEY
	case "5": // HC RX (HTTPS)
		return qtype == rrHTTPS
	case "6": // HC VX (SVCB)
		return qtype == rrSVCB
	case "1f":
		switch qtype {
		case rrTXT, rrNULL, rrA, rrAAAA, rrNS, rrCNAME, rrMX, rrSRV, rrSVCB, rrHTTPS:
			return true
		}
	case "max": // MaxDNS: every qtype its rrPayload decodes
		switch qtype {
		case rrA, rrNS, rrMD, rrMF, rrCNAME, rrSOA, rrMR, rrNULL,
			rrPTR, rrMINFO, rrMX, rrTXT, rrTech22, rrSIG, rrKEY,
			rrAAAA, rrLOC, rrEID, rrNIMLOC, rrSRV, rrATMA, rrCERT,
			rrAPL, rrDS, rrSSHFP, rrDNSKEY, rrTLSA, rrSMIMEA,
			rrOPENPGPKEY, rrSVCB, rrHTTPS, rrSPF, rrURI, rrCAA:
			return true
		}
	default: // upstream dnstt
		return qtype == rrTXT
	}
	return false
}

// payloadLimitFor caps downstream payload bytes for a QTYPE so the
// whole response stays within the adaptive allowed size, using the
// actual question wire length of this query. The old limit assumed
// a worst-case 255-byte question name (computeMaxEncodedPayload),
// so with a real ~150-byte name every response was underfilled by
// ~100 bytes at 1232 and ~50% at 512 — sustained downstream
// (streaming video) paid that on every poll (25 Dec 2026).
// sendLoop still trims the bundle to the exact cap, so a slight
// overestimate here costs nothing; underestimate is the waste.
func payloadLimitFor(qtype uint16, allowed, questionWire int) int {
	// header 12 + question + answer RR header 12 (compression
	// pointer) + OPT 11 + slack for encoding length bytes.
	room := allowed - 12 - questionWire - 12 - 11 - 8
	if room < 64 {
		room = 64
	}
	switch qtype {
	case rrA:
		// 4 payload bytes per 16 wire bytes (one RR each).
		return room / 4
	case rrAAAA:
		// 16 payload bytes per 28 wire bytes.
		return room * 16 / 28
	case rrNS, rrMD, rrMF, rrCNAME, rrMR, rrPTR:
		// base32 name encoding: 5 payload per 8 chars + suffix.
		return room*5/8 - 16
	case rrMX:
		return room*5/8 - 18
	case rrSRV:
		return room*5/8 - 22
	case rrSOA:
		// name + root rname + 20-byte trailer.
		return room*5/8 - 37
	case rrMINFO:
		// name + root emailbx.
		return room*5/8 - 17
	case rrSIG:
		// 18-byte header + base32 name.
		return room*5/8 - 34
	case rrDNSKEY:
		// MaxDNS skips only the 4-byte header; HC marker name
		// makes its answer longer, but sendLoop trims to the
		// exact wire cap, so the larger limit is safe.
		return room - 4
	case rrLOC:
		return room - 16
	case rrCERT:
		return room - 5
	case rrDS, rrKEY, rrURI:
		return room - 4
	case rrTLSA, rrSMIMEA:
		return room - 3
	case rrSSHFP:
		return room - 2
	case rrCAA:
		// base32 value: 5 payload per 8 chars + flags/tag overhead.
		return room*5/8 - 7
	case rrSVCB, rrHTTPS:
		return room - 8
	case rrTXT, rrSPF:
		return room - room/255 - 1
	default: // rrNULL and anything else: raw payload
		return room
	}
}

func encodeNameRData(payload []byte) []byte {
	if len(payload) == 0 {
		return []byte("\x05dnstt\x07invalid\x00")
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload)
	enc = strings.ToLower(enc)
	var buf bytes.Buffer
	for len(enc) > 63 {
		buf.WriteByte(63)
		buf.WriteString(enc[:63])
		enc = enc[63:]
	}
	buf.WriteByte(byte(len(enc)))
	buf.WriteString(enc)
	buf.WriteString("\x07invalid\x00")
	return buf.Bytes()
}

// svcbMarker reports whether SVCB/HTTPS payloads carry the HC
// 0x01 marker byte. 1FTunnel and MaxDNS carry the raw payload.
func svcbMarker(mode string) bool {
	return mode != "1f" && mode != "max"
}

// encodeCAARData carries payload as a CAA record: flags=0,
// tag "issue", value = base32 uppercase without padding (the
// DeemXray DNSTT convention; MaxDNS CAA mode is assumed to
// follow it until a phone test proves otherwise).
func encodeCAARData(payload []byte) []byte {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload)
	data := []byte{0, 5, 'i', 's', 's', 'u', 'e'}
	return append(data, enc...)
}

// rdataFor builds the Answer RDATA carrying payload for qtype.
// The MaxDNS shapes follow its rrPayload decoder exactly
// (30 Dec 2026, read from the app): raw types carry the payload
// as-is, header types are skipped by a fixed byte count
// (DS/KEY/URI 4, SSHFP 2, TLSA/SMIMEA 3, CERT 5, LOC 16,
// DNSKEY 4 — no HC marker name, which corrupted the framing),
// name types carry base32 in a name, SOA/MINFO carry it in the
// first name with a root second name, SIG after an 18-byte
// header, SPF like TXT, CAA as base32 in the issue value.
func rdataFor(qtype uint16, mode string, payload []byte) []byte {
	switch qtype {
	case rrTXT, rrSPF:
		return dns.EncodeRDataTXT(payload)
	case rrDNSKEY:
		data := []byte{0, 0, 3, 253}
		if mode != "max" {
			// HC FT convention: marker name after the header.
			data = append(data, []byte("\x06dnskey\x07eprodev\x03org\x00")...)
		}
		return append(data, payload...)
	case rrCAA:
		return encodeCAARData(payload)
	case rrSVCB, rrHTTPS:
		v := payload
		if svcbMarker(mode) {
			v = append([]byte{1}, payload...)
		}
		data := []byte{0, 1, 0, 0xff, 0x00, byte(len(v) >> 8), byte(len(v))}
		return append(data, v...)
	case rrNS, rrMD, rrMF, rrCNAME, rrMR, rrPTR:
		return encodeNameRData(payload)
	case rrMX:
		return append([]byte{0, 0}, encodeNameRData(payload)...)
	case rrSRV:
		return append([]byte{0, 0, 0, 0, 0, 0}, encodeNameRData(payload)...)
	case rrSOA:
		data := encodeNameRData(payload)
		data = append(data, 0) // root rname: decodes empty
		return append(data, make([]byte, 20)...)
	case rrMINFO:
		data := encodeNameRData(payload)
		return append(data, 0) // root emailbx
	case rrSIG:
		return append(make([]byte, 18), encodeNameRData(payload)...)
	case rrDS, rrKEY, rrURI:
		return append(make([]byte, 4), payload...)
	case rrSSHFP:
		return append(make([]byte, 2), payload...)
	case rrTLSA, rrSMIMEA:
		return append(make([]byte, 3), payload...)
	case rrCERT:
		return append(make([]byte, 5), payload...)
	case rrLOC:
		return append(make([]byte, 16), payload...)
	default: // NULL, A/AAAA chunks handled by caller, raw tech
		return payload
	}
}

// encodeAnswer builds Answer RRs carrying payload for the query type.
// Empty payload yields the same placeholder shapes the reference
// HC/1FTunnel servers return.
func encodeAnswer(name dns.Name, qtype, class uint16, mode string, payload []byte) []dns.RR {
	mk := func(data []byte) dns.RR {
		return dns.RR{Name: name, Type: qtype, Class: class, TTL: responseTTL, Data: data}
	}
	switch qtype {
	case rrA:
		if len(payload) == 0 {
			return []dns.RR{mk([]byte{0, 0, 0, 0})}
		}
		var rrs []dns.RR
		for len(payload) > 0 {
			chunk := make([]byte, 4)
			copy(chunk, payload)
			rrs = append(rrs, mk(chunk))
			if len(payload) <= 4 {
				break
			}
			payload = payload[4:]
		}
		return rrs
	case rrAAAA:
		if len(payload) == 0 {
			return []dns.RR{mk(make([]byte, 16))}
		}
		var rrs []dns.RR
		for len(payload) > 0 {
			chunk := make([]byte, 16)
			copy(chunk, payload)
			rrs = append(rrs, mk(chunk))
			if len(payload) <= 16 {
				break
			}
			payload = payload[16:]
		}
		return rrs
	default:
		return []dns.RR{mk(rdataFor(qtype, mode, payload))}
	}
}

// --- fast response wire builder ---
// WireFormat() builds a name-compression map with a String() key
// per label suffix, and the old sendLoop called it repeatedly
// inside trimBundle (once per trimmed packet plus once final):
// ~31 us and 526 allocs per response in benchmarks. At >1000
// flood polls/s that alone saturates a core on a small VPS
// (182, 27 Dec 2026: slowdns 62-104% CPU). Responses here have a
// fixed shape (one question, answer name = question name, at
// most one OPT), so build the wire bytes directly in one
// allocation and compute the exact length analytically for
// trimming. Anything outside that shape falls back to
// WireFormat.

func txtRDataLen(n int) int {
	if n == 0 {
		return 1
	}
	return n + (n+254)/255
}

func nameRDataLen(n int) int {
	if n == 0 {
		return len("\x05dnstt\x07invalid\x00")
	}
	chars := (n*8 + 4) / 5 // base32, no padding
	return chars + (chars+62)/63 + len("\x07invalid\x00")
}

// answerWireLen is the exact wire length of the Answer section
// carrying a framed payload of n bytes (RR headers included).
func answerWireLen(qtype uint16, mode string, n int) int {
	switch qtype {
	case rrA:
		count := (n + 3) / 4
		if count < 1 {
			count = 1
		}
		return count * 16 // pointer+type+class+ttl+rdlen+4
	case rrAAAA:
		count := (n + 15) / 16
		if count < 1 {
			count = 1
		}
		return count * 28
	case rrDNSKEY:
		if mode == "max" {
			return 12 + 4 + n
		}
		return 12 + 24 + n
	case rrCAA:
		chars := (n*8 + 4) / 5 // base32, no padding
		return 12 + 7 + chars
	case rrSVCB, rrHTTPS:
		marker := 0
		if svcbMarker(mode) {
			marker = 1
		}
		return 12 + 7 + marker + n
	case rrNS, rrMD, rrMF, rrCNAME, rrMR, rrPTR:
		return 12 + nameRDataLen(n)
	case rrMX:
		return 12 + 2 + nameRDataLen(n)
	case rrSRV:
		return 12 + 6 + nameRDataLen(n)
	case rrSOA:
		return 12 + nameRDataLen(n) + 1 + 20
	case rrMINFO:
		return 12 + nameRDataLen(n) + 1
	case rrSIG:
		return 12 + 18 + nameRDataLen(n)
	case rrDS, rrKEY, rrURI:
		return 12 + 4 + n
	case rrSSHFP:
		return 12 + 2 + n
	case rrTLSA, rrSMIMEA:
		return 12 + 3 + n
	case rrCERT:
		return 12 + 5 + n
	case rrLOC:
		return 12 + 16 + n
	case rrTXT, rrSPF:
		return 12 + txtRDataLen(n)
	default: // NULL and raw tech types
		return 12 + n
	}
}

func questionWireLen(q dns.Question) int {
	n := 4 + 1 // qtype+qclass+root label
	for _, label := range q.Name {
		n += len(label) + 1
	}
	return n
}

// responseWireLen returns the exact response length, or ok=false
// when the message is outside the fast-path shape.
func responseWireLen(resp *dns.Message, mode string, payloadLen int, hasAnswer bool) (int, bool) {
	if len(resp.Question) != 1 || len(resp.Authority) != 0 || len(resp.Answer) != 0 {
		return 0, false
	}
	n := 12 + questionWireLen(resp.Question[0])
	if hasAnswer {
		n += answerWireLen(resp.Question[0].Type, mode, payloadLen)
	}
	for _, rr := range resp.Additional {
		if rr.Type != dns.RRTypeOPT || len(rr.Name) != 0 {
			return 0, false
		}
		n += 11 + len(rr.Data)
	}
	return n, true
}

func appendAnswerRData(dst []byte, qtype uint16, mode string, payload []byte) []byte {
	return append(dst, rdataFor(qtype, mode, payload)...)
}

// buildResponseWire serializes resp with an Answer carrying
// payload (hasAnswer=false: no Answer section, for error/empty
// replies). Byte-identical to setting Answer=encodeAnswer(...)
// and calling WireFormat for the shapes handled here; the
// answer name is a compression pointer to the question name.
func buildResponseWire(resp *dns.Message, mode string, payload []byte, hasAnswer bool) []byte {
	total, ok := responseWireLen(resp, mode, len(payload), hasAnswer)
	if !ok {
		if hasAnswer && len(resp.Question) == 1 {
			q := resp.Question[0]
			resp.Answer = encodeAnswer(q.Name, q.Type, q.Class, mode, payload)
		}
		buf, err := resp.WireFormat()
		if err != nil {
			return nil
		}
		return buf
	}
	q := resp.Question[0]
	anCount := 0
	if hasAnswer {
		anCount = 1
		if q.Type == rrA {
			anCount = (len(payload) + 3) / 4
		} else if q.Type == rrAAAA {
			anCount = (len(payload) + 15) / 16
		}
		if anCount < 1 {
			anCount = 1
		}
	}
	buf := make([]byte, 0, total)
	buf = binary.BigEndian.AppendUint16(buf, resp.ID)
	buf = binary.BigEndian.AppendUint16(buf, resp.Flags)
	buf = binary.BigEndian.AppendUint16(buf, 1)
	buf = binary.BigEndian.AppendUint16(buf, uint16(anCount))
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(resp.Additional)))
	for _, label := range q.Name {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, q.Type)
	buf = binary.BigEndian.AppendUint16(buf, q.Class)
	if hasAnswer {
		if q.Type == rrA || q.Type == rrAAAA {
			chunk := 4
			if q.Type == rrAAAA {
				chunk = 16
			}
			rest := payload
			for i := 0; i < anCount; i++ {
				buf = append(buf, 0xc0, 0x0c)
				buf = binary.BigEndian.AppendUint16(buf, q.Type)
				buf = binary.BigEndian.AppendUint16(buf, q.Class)
				buf = binary.BigEndian.AppendUint32(buf, responseTTL)
				buf = binary.BigEndian.AppendUint16(buf, uint16(chunk))
				n := chunk
				if len(rest) < n {
					n = len(rest)
				}
				buf = append(buf, rest[:n]...)
				for j := n; j < chunk; j++ {
					buf = append(buf, 0)
				}
				rest = rest[n:]
			}
		} else {
			rdlen := answerWireLen(q.Type, mode, len(payload)) - 12
			buf = append(buf, 0xc0, 0x0c)
			buf = binary.BigEndian.AppendUint16(buf, q.Type)
			buf = binary.BigEndian.AppendUint16(buf, q.Class)
			buf = binary.BigEndian.AppendUint32(buf, responseTTL)
			buf = binary.BigEndian.AppendUint16(buf, uint16(rdlen))
			buf = appendAnswerRData(buf, q.Type, mode, payload)
		}
	}
	for _, rr := range resp.Additional {
		buf = append(buf, 0)
		buf = binary.BigEndian.AppendUint16(buf, rr.Type)
		buf = binary.BigEndian.AppendUint16(buf, rr.Class)
		buf = binary.BigEndian.AppendUint32(buf, rr.TTL)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rr.Data)))
		buf = append(buf, rr.Data...)
	}
	return buf
}

// --- demultiplexing PacketConn ---

type rzHandler struct {
	name   string
	domain dns.Name
	// domainWire is domain in lowercase wire form (length-prefixed
	// labels + root), precomputed for allocation-free suffix
	// matching in demuxWorker.
	domainWire []byte
	privkey    []byte
	upstream   string
	routes     map[string]string // WS path -> host:port (xray-route)
	mode       string
	forward    string // raw UDP forward target (DNSTT Xray), if set
	queue      chan rzPacket
	stats      *rzStats
}

// rzStats counts queries/responses per handler for the 30 s
// stats log line (28 Dec 2026): HC download feels faster than
// the other apps, and comparing poll rate, response bytes and
// average response size per app (HC/Surya/DNSTT forwarded,
// 1FTunnel handled here) needs numbers, not guesses.
type rzStats struct {
	queries atomic.Int64
	dups    atomic.Int64
	resp    atomic.Int64
	bytes   atomic.Int64
	maxResp atomic.Int64
	// qtypes counts queries by QTYPE (index 258 = >257). The
	// MaxDNS failure on noob (30 Dec 2026) was invisible in
	// the old stats line: most polls used tech qtypes that
	// were answered NXDOMAIN, and nothing logged which.
	qtypes [259]atomic.Int64
}

func (s *rzStats) addResp(n int) {
	if s == nil {
		return
	}
	s.resp.Add(1)
	s.bytes.Add(int64(n))
	for {
		m := s.maxResp.Load()
		if int64(n) <= m || s.maxResp.CompareAndSwap(m, int64(n)) {
			break
		}
	}
}

// 1FTunnel adaptive-size evidence, logged with the stats line:
// how many polls advertised only 512 (no/small EDNS, hard cap)
// vs more, and the average allowed size sendLoop used.
var (
	statEdns512  atomic.Int64
	statEdnsBig  atomic.Int64
	statAllowed  atomic.Int64
	statAllowedN atomic.Int64
)

func statsLoop(handlers []*rzHandler) {
	for {
		time.Sleep(30 * time.Second)
		for _, h := range handlers {
			if h.stats == nil {
				continue
			}
			q := h.stats.queries.Swap(0)
			d := h.stats.dups.Swap(0)
			r := h.stats.resp.Swap(0)
			b := h.stats.bytes.Swap(0)
			m := h.stats.maxResp.Swap(0)
			if q == 0 && r == 0 {
				continue
			}
			avg := int64(0)
			if r > 0 {
				avg = b / r
			}
			log.Printf("stats30s %s q=%d dup=%d resp=%d bytes=%d avgResp=%d maxResp=%d",
				h.name, q, d, r, b, avg, m)
			var qt strings.Builder
			for i := range h.stats.qtypes {
				if c := h.stats.qtypes[i].Swap(0); c > 0 {
					fmt.Fprintf(&qt, " %d:%d", i, c)
				}
			}
			if qt.Len() > 0 {
				log.Printf("stats30s %s qtypes%s", h.name, qt.String())
			}
		}
		e512 := statEdns512.Swap(0)
		ebig := statEdnsBig.Swap(0)
		asum := statAllowed.Swap(0)
		an := statAllowedN.Swap(0)
		if an > 0 {
			log.Printf("stats30s 1f-size edns512=%d ednsBig=%d avgAllowed=%d",
				e512, ebig, asum/an)
		}
	}
}

type rzPacket struct {
	buf  []byte
	addr net.Addr
}

type rzConn struct {
	h    *rzHandler
	real net.PacketConn
	mu   *sync.Mutex
}

func (c *rzConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-c.h.queue
	if !ok {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, pkt.buf)
	putUDPBuf(pkt.buf)
	return n, pkt.addr, nil
}
func (c *rzConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	capture("out", addr, p)
	// net.UDPConn.WriteTo is safe for concurrent use; the old
	// global mutex serialized every response from every handler
	// behind one lock for no ordering guarantee UDP provides.
	n, err := c.real.WriteTo(p, addr)
	if err == nil {
		c.h.stats.addResp(n)
	}
	// p was built fresh for this response and is never reused by
	// the caller, so the duplicate cache can keep it as-is
	// instead of copying ~1 KB per response.
	dupCompleteOwned(c.real, c.mu, p, true)
	return n, err
}
func (c *rzConn) Close() error                       { return nil }
func (c *rzConn) LocalAddr() net.Addr                { return c.real.LocalAddr() }
func (c *rzConn) SetDeadline(t time.Time) error      { return nil }
func (c *rzConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *rzConn) SetWriteDeadline(t time.Time) error { return nil }

// udpBufPool recycles 4096-byte read buffers. demuxWorker used
// to allocate 4096 bytes plus an exact-size copy per query;
// at flood-poll rates that churn feeds GC CPU.
var udpBufPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 4096)
	return &b
}}

func getUDPBuf() []byte {
	return *udpBufPool.Get().(*[]byte)
}

func putUDPBuf(b []byte) {
	if cap(b) != 4096 {
		return
	}
	b = b[:4096]
	udpBufPool.Put(&b)
}

// rateLimitedLogger keeps a hot-path log line from flooding the
// journal (and burning CPU formatting it) thousands of times a
// second when a queue fills under a query flood.
type rateLimitedLogger struct {
	last       atomic.Int64
	suppressed atomic.Int64
}

func (l *rateLimitedLogger) Logf(format string, args ...interface{}) {
	now := time.Now().UnixNano()
	last := l.last.Load()
	if now-last < int64(5*time.Second) {
		l.suppressed.Add(1)
		return
	}
	if !l.last.CompareAndSwap(last, now) {
		l.suppressed.Add(1)
		return
	}
	if n := l.suppressed.Swap(0); n > 0 {
		log.Printf(format+" (suppressed %d similar)", append(args, n)...)
	} else {
		log.Printf(format, args...)
	}
}

var queueFullLog rateLimitedLogger

// --- duplicate query cache ---
// Real clients/resolvers send thousands of duplicate queries; the
// reference server answers duplicates with the identical response
// ("salinan query dijawab sama") instead of consuming fresh
// downstream packets for each copy.
type dupEntry struct {
	resp    []byte
	waiters []net.Addr
	created time.Time
	expiry  time.Time
	done    bool
}

// dupCacheMax is a hard cap on cached duplicate queries. Without it
// the cache grew with the unique-query rate (every KCP segment and
// DNSTT poll is a unique qname) and, together with a timer per
// entry, held hundreds of MB on a busy server. When full, new
// queries are simply not cached and are handled normally.
const dupCacheMax = 8192

var dupCache = struct {
	sync.Mutex
	m map[string]*dupEntry
}{m: make(map[string]*dupEntry)}

var dupSweepOnce sync.Once

// dupSweepLoop forgets expired entries: completed ones after their
// replay window, incomplete ones (upstream never answered) after
// 4 s so a later retry is handled again instead of being
// swallowed as a duplicate. Windows stay short: resolver copies
// arrive within a second or two, while a long replay window can
// answer a reused ID+qname poll with a stale response and starve
// downstream delivery for its whole duration.
func dupSweepLoop() {
	for {
		time.Sleep(5 * time.Second)
		now := time.Now()
		dupCache.Lock()
		for k, e := range dupCache.m {
			if (e.done && now.After(e.expiry)) ||
				(!e.done && now.Sub(e.created) > 4*time.Second) {
				delete(dupCache.m, k)
			}
		}
		dupCache.Unlock()
	}
}

// questionWire is the result of a lightweight header+question
// parse: no label allocations, unlike MessageFromWireFormat
// (~5 us, 106 allocs). demux and the duplicate cache only need
// ID, QTYPE and the raw QNAME; the handler's recvLoop still does
// the full parse once for queries that reach it.
type questionWire struct {
	id     uint16
	qtype  uint16
	name   []byte // wire form, length-prefixed labels + root
	labels [32]int
	nLabel int
}

// parseQuestionWire parses header + first question. ok=false for
// anything malformed, compressed, or not exactly one question;
// callers drop those exactly as the old full parse did.
func parseQuestionWire(buf []byte) (questionWire, bool) {
	var qw questionWire
	if len(buf) < 12+5 {
		return qw, false
	}
	if binary.BigEndian.Uint16(buf[4:6]) != 1 { // QDCOUNT
		return qw, false
	}
	qw.id = binary.BigEndian.Uint16(buf[0:2])
	off := 12
	for {
		if off >= len(buf) {
			return qw, false
		}
		l := int(buf[off])
		if l == 0 {
			off++
			break
		}
		if l > 63 || off+1+l > len(buf) || qw.nLabel >= len(qw.labels) {
			return qw, false
		}
		qw.labels[qw.nLabel] = off - 12
		qw.nLabel++
		off += 1 + l
		if off-12 > 255 {
			return qw, false
		}
	}
	if off+4 > len(buf) {
		return qw, false
	}
	qw.name = buf[12:off]
	qw.qtype = binary.BigEndian.Uint16(buf[off : off+2])
	return qw, true
}

// dupKeyWire builds the duplicate-cache key from a parsed
// question: ID + QTYPE + lowercase wire QNAME, one allocation.
// The old key used fmt.Sprintf + Name.String() (10 allocs) and
// dupComplete re-parsed the whole response to rebuild it.
func dupKeyWire(qw questionWire) string {
	var b strings.Builder
	b.Grow(4 + len(qw.name))
	b.WriteByte(byte(qw.id >> 8))
	b.WriteByte(byte(qw.id))
	b.WriteByte(byte(qw.qtype >> 8))
	b.WriteByte(byte(qw.qtype))
	for _, c := range qw.name {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func dupKey(msg *dns.Message) string {
	if len(msg.Question) != 1 {
		return ""
	}
	q := msg.Question[0]
	var b strings.Builder
	b.Grow(4 + questionWireLen(q))
	b.WriteByte(byte(msg.ID >> 8))
	b.WriteByte(byte(msg.ID))
	b.WriteByte(byte(q.Type >> 8))
	b.WriteByte(byte(q.Type))
	for _, label := range q.Name {
		b.WriteByte(byte(len(label)))
		for _, c := range label {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
	}
	b.WriteByte(0)
	return b.String()
}

// dupCheck returns true if the packet was a duplicate and has been
// handled (replayed or queued as waiter).
func dupCheck(real net.PacketConn, mu *sync.Mutex, key string, addr net.Addr) bool {
	if key == "" {
		return false
	}
	dupSweepOnce.Do(func() { go dupSweepLoop() })
	now := time.Now()
	dupCache.Lock()
	e, ok := dupCache.m[key]
	if ok && e.done && now.After(e.expiry) {
		delete(dupCache.m, key)
		ok = false
	}
	if !ok {
		if len(dupCache.m) >= dupCacheMax {
			// Cache full: handle this query normally without
			// caching it, rather than growing without bound.
			dupCache.Unlock()
			return false
		}
		dupCache.m[key] = &dupEntry{created: now, expiry: now.Add(30 * time.Second)}
		dupCache.Unlock()
		return false
	}
	if e.done {
		resp := e.resp
		dupCache.Unlock()
		// Replay directly instead of spawning a goroutine per
		// duplicate copy.
		real.WriteTo(resp, addr)
		return true
	}
	// Coalesce: duplicate copies arriving while the first query is
	// still in flight wait for the same response instead of each
	// consuming a fresh downstream packet / upstream query.
	if len(e.waiters) < 64 {
		e.waiters = append(e.waiters, addr)
	}
	dupCache.Unlock()
	return true
}

func dupComplete(real net.PacketConn, mu *sync.Mutex, buf []byte) {
	dupCompleteOwned(real, mu, buf, false)
}

// dupCompleteOwned records a finished response for duplicate
// replay. owned=true means buf will never be reused or mutated
// by the caller, so it is kept without copying.
func dupCompleteOwned(real net.PacketConn, mu *sync.Mutex, buf []byte, owned bool) {
	qw, ok := parseQuestionWire(buf)
	if !ok {
		return
	}
	key := dupKeyWire(qw)
	dupCache.Lock()
	e, ok := dupCache.m[key]
	if !ok || e.done {
		dupCache.Unlock()
		return
	}
	e.done = true
	if owned {
		e.resp = buf
	} else {
		e.resp = append([]byte(nil), buf...)
	}
	e.expiry = time.Now().Add(4 * time.Second)
	waiters := e.waiters
	e.waiters = nil
	dupCache.Unlock()
	for _, addr := range waiters {
		real.WriteTo(buf, addr)
	}
}

// --- optional packet capture for diagnosis ---
var captureFile string
var captureMu sync.Mutex
var captureBytes int64

func capture(dir string, addr net.Addr, buf []byte) {
	if captureFile == "" {
		return
	}
	captureMu.Lock()
	defer captureMu.Unlock()
	if captureBytes > 32*1024*1024 {
		return
	}
	f, err := os.OpenFile(captureFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	line := fmt.Sprintf("%d %s %s %s\n", time.Now().UnixMilli(), dir, addr.String(), hex.EncodeToString(buf))
	f.WriteString(line)
	captureBytes += int64(len(line))
	f.Close()
}

// domainWireForm returns domain in lowercase wire form.
func domainWireForm(domain dns.Name) []byte {
	n := 1
	for _, label := range domain {
		n += len(label) + 1
	}
	buf := make([]byte, 0, n)
	for _, label := range domain {
		buf = append(buf, byte(len(label)))
		for _, c := range label {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf = append(buf, c)
		}
	}
	return append(buf, 0)
}

// matchHandler picks the handler whose domain is the longest
// label-boundary suffix of the question name, comparing raw
// wire bytes case-insensitively with no allocations. The old
// code full-parsed every query here and TrimSuffix allocated a
// lowercase copy of every label for every handler.
func matchHandler(qw questionWire, handlers []*rzHandler) *rzHandler {
	var best *rzHandler
	for _, h := range handlers {
		dw := h.domainWire
		if len(dw) == 0 || len(dw) > len(qw.name) {
			continue
		}
		off := len(qw.name) - len(dw)
		// Suffix must start at a label boundary (or be the
		// whole name), not inside a label.
		boundary := off == 0
		for i := 0; i < qw.nLabel && !boundary; i++ {
			boundary = qw.labels[i] == off
		}
		if !boundary {
			continue
		}
		match := true
		for i, c := range qw.name[off:] {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != dw[i] {
				match = false
				break
			}
		}
		if match && (best == nil || len(dw) > len(best.domainWire)) {
			best = h
		}
	}
	return best
}

// demuxLoop reads the real UDP socket and routes each DNS packet to
// the handler whose domain is the longest suffix of the QNAME.
// Forward handlers relay raw to their UDP target and back.
// Four concurrent readers drain the socket: with one reader the
// 416 KB kernel buffer overflowed under resolver query bursts
// (4.27M socket drops in ~8 h on noob, 87k on 233, 26 Dec 2026)
// while CPU sat idle, losing KCP segments en masse. Draining
// faster beats a bigger buffer, which only queues stale queries
// (the 4 MB buffer felt heavier on the phone, 22 Dec 2026).
// net.UDPConn ReadFrom is safe for concurrent use; KCP tolerates
// the slight query reordering.
func demuxLoop(real net.PacketConn, handlers []*rzHandler, mu *sync.Mutex) error {
	for _, h := range handlers {
		if h.domainWire == nil {
			h.domainWire = domainWireForm(h.domain)
		}
		if h.stats == nil {
			h.stats = &rzStats{}
		}
	}
	go statsLoop(handlers)
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { errCh <- demuxWorker(real, handlers, mu) }()
	}
	return <-errCh
}

func demuxWorker(real net.PacketConn, handlers []*rzHandler, mu *sync.Mutex) error {
	for {
		buf := getUDPBuf()
		n, addr, err := real.ReadFrom(buf)
		if err != nil {
			putUDPBuf(buf)
			return err
		}
		buf = buf[:n]
		qw, ok := parseQuestionWire(buf)
		if !ok {
			putUDPBuf(buf)
			continue
		}
		best := matchHandler(qw, handlers)
		if best == nil {
			putUDPBuf(buf)
			continue
		}
		capture("in", addr, buf)
		// Duplicate cache/coalescing applies to every handler,
		// including the raw DNSTT Xray (DeemXray) forwarder:
		// resolver copies of the same query are answered with the
		// identical response instead of being forwarded to Xray
		// again and again, which floods the operator resolver and
		// drowns the real data ("bengong").
		if best.stats != nil {
			best.stats.queries.Add(1)
			qi := int(qw.qtype)
			if qi > 257 {
				qi = 258
			}
			best.stats.qtypes[qi].Add(1)
		}
		if dupCheck(real, mu, dupKeyWire(qw), addr) {
			if best.stats != nil {
				best.stats.dups.Add(1)
			}
			putUDPBuf(buf)
			continue
		}
		if best.forward != "" {
			forwardUDP(real, mu, best, buf, addr)
			putUDPBuf(buf)
			continue
		}
		select {
		case best.queue <- rzPacket{buf, addr}:
			// Buffer ownership passes to rzConn.ReadFrom,
			// which returns it to the pool.
		default:
			queueFullLog.Logf("%s: queue full, dropping query", best.name)
			putUDPBuf(buf)
		}
	}
}

// Forward sessions are capped and short-lived. Operator resolvers
// rotate their source port per query, so a session per client
// address is usually used once; with a 64 KB read buffer and a
// 180 s idle timeout, thousands of one-shot sessions accumulated
// to over 1 GB RSS in two hours on noob (23 Dec 2026).
//
// But the cap must not evict a session whose response has not come
// back yet: the HC loopback holds a poll query up to ~1 s waiting
// for downstream data, and at HC query rates a 1024 cap with 60 s
// idle stayed permanently full on noob (1012 sockets, 25 Dec
// 2026), so every new query evicted a seconds-old session and
// dropped its pending response — the HC client saw fast timeouts
// and the session died with EOF within minutes. Now: cap 4096,
// 15 s idle (a one-shot session is dead weight after its response;
// the tunnel is keyed by ClientID, not source address, so a later
// query from the same address just opens a fresh session), and
// eviction skips sessions with a response still pending, growing
// past the cap up to a hard cap before dropping a pending one.
const (
	fwdSessionsMax     = 4096
	fwdSessionsHardMax = 8192
	fwdIdleTimeout     = 15 * time.Second
	fwdRespBufSize     = 4096
)

type fwdConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
}

type fwdSession struct {
	conn     fwdConn
	lastUsed time.Time
	// pending counts queries written whose response has not been
	// read back yet. Guarded by fwdSessions.Lock.
	pending int
}

var fwdSessions = struct {
	sync.Mutex
	m map[string]*fwdSession
}{m: make(map[string]*fwdSession)}

// fwdDial opens a UDP session to the forward target. It is a
// variable so tests can substitute fake connections.
var fwdDial = func(target string) (fwdConn, error) {
	ua, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return nil, err
	}
	// Kernel buffers stay generous (capped by rmem_max/wmem_max,
	// 416 KB live) so DNSTT responses from Xray are not dropped in
	// bursts; kernel memory is not process RSS.
	conn.SetReadBuffer(2 << 20)
	conn.SetWriteBuffer(2 << 20)
	return conn, nil
}

// fwdGet returns the session for key, creating it if needed and
// evicting approximately least recently used sessions beyond the cap.
// Caller must hold fwdSessions.Lock; evicted connections are
// returned so the caller can close them after unlocking.
func fwdGet(key, target string, now time.Time) (*fwdSession, bool, []fwdConn, error) {
	if sess, ok := fwdSessions.m[key]; ok {
		sess.lastUsed = now
		return sess, false, nil, nil
	}
	conn, err := fwdDial(target)
	if err != nil {
		return nil, false, nil, err
	}
	sess := &fwdSession{conn: conn, lastUsed: now}
	fwdSessions.m[key] = sess
	var evicted []fwdConn
	for len(fwdSessions.m) > fwdSessionsMax {
		oldestKey := ""
		var oldest *fwdSession
		oldestPendingKey := ""
		var oldestPending *fwdSession
		// Approximate LRU: sample at most 64 sessions (map
		// iteration starts at a random bucket) instead of
		// scanning all 4096 under the global lock for every new
		// resolver address; resolver ports rotate, so at cap the
		// full scan ran hundreds of times a second and blocked
		// every forward handler (27 Dec 2026 CPU fix).
		sampled := 0
		for k, s := range fwdSessions.m {
			if k == key {
				continue
			}
			sampled++
			if sampled > 64 {
				break
			}
			if s.pending > 0 {
				if oldestPending == nil || s.lastUsed.Before(oldestPending.lastUsed) {
					oldestPendingKey, oldestPending = k, s
				}
				continue
			}
			if oldest == nil || s.lastUsed.Before(oldest.lastUsed) {
				oldestKey, oldest = k, s
			}
		}
		if oldest == nil {
			// Every session is still waiting for its response.
			// Grow past the cap rather than drop a pending
			// response; only the hard cap forces eviction.
			if len(fwdSessions.m) <= fwdSessionsHardMax || oldestPending == nil {
				break
			}
			oldestKey, oldest = oldestPendingKey, oldestPending
		}
		delete(fwdSessions.m, oldestKey)
		evicted = append(evicted, oldest.conn)
	}
	return sess, true, evicted, nil
}

// forwardUDP relays DNSTT Xray packets through a persistent UDP
// session per client address, like the old forwarder, instead of a
// fresh socket per packet.
func forwardUDP(real net.PacketConn, mu *sync.Mutex, h *rzHandler, buf []byte, addr net.Addr) {
	target := h.forward
	key := addr.String() + "->" + target
	fwdSessions.Lock()
	sess, created, evicted, err := fwdGet(key, target, time.Now())
	fwdSessions.Unlock()
	for _, c := range evicted {
		c.Close()
	}
	if err != nil {
		return
	}
	if created {
		go func(sess *fwdSession, addr net.Addr, key string) {
			resp := make([]byte, fwdRespBufSize)
			for {
				sess.conn.SetReadDeadline(time.Now().Add(fwdIdleTimeout))
				n, err := sess.conn.Read(resp)
				if err != nil {
					fwdSessions.Lock()
					if fwdSessions.m[key] == sess {
						delete(fwdSessions.m, key)
					}
					fwdSessions.Unlock()
					sess.conn.Close()
					return
				}
				fwdSessions.Lock()
				sess.lastUsed = time.Now()
				if sess.pending > 0 {
					sess.pending--
				}
				fwdSessions.Unlock()
				capture("out", addr, resp[:n])
				if _, err := real.WriteTo(resp[:n], addr); err == nil {
					h.stats.addResp(n)
				}
				// Complete the duplicate-cache entry so coalesced
				// copies of this query get the identical response.
				dupComplete(real, mu, resp[:n])
			}
		}(sess, addr, key)
	}
	fwdSessions.Lock()
	sess.pending++
	sess.lastUsed = time.Now()
	fwdSessions.Unlock()
	if _, err := sess.conn.Write(buf); err != nil {
		fwdSessions.Lock()
		if sess.pending > 0 {
			sess.pending--
		}
		fwdSessions.Unlock()
	}
}

// routeUpstream picks the TCP upstream for a stream. With xray routes
// configured it peeks at the first bytes (HTTP WS request line) and
// matches the path; the peeked bytes are replayed via the returned
// reader wrapper in handleStream.
func parseRoutes(spec string) (map[string]string, error) {
	routes := make(map[string]string)
	if spec == "" {
		return routes, nil
	}
	for _, part := range strings.Split(spec, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 || !strings.HasPrefix(kv[0], "/") {
			return nil, fmt.Errorf("xray-route %q: format PATH=HOST:PORT", part)
		}
		if _, _, err := net.SplitHostPort(kv[1]); err != nil {
			return nil, fmt.Errorf("xray-route %q: alamat tidak valid", part)
		}
		routes[kv[0]] = kv[1]
	}
	return routes, nil
}

// peekRoute reads the first line if it looks like HTTP and returns
// the routed upstream plus a reader that replays consumed bytes.
func peekRoute(first []byte, routes map[string]string, fallback string) string {
	s := string(first)
	// "GET /vless HTTP/1.1" etc.
	fields := strings.Fields(s)
	if len(fields) >= 2 && strings.HasPrefix(fields[1], "/") {
		path := strings.SplitN(fields[1], "?", 2)[0]
		if up, ok := routes[path]; ok {
			return up
		}
	}
	return fallback
}
