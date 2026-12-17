package main

// ROODYZAIN combined SlowDNS: one process, one UDP socket, several
// tunnel domains. HC (TXT/NULL/DNSKEY/SVCB/HTTPS), 1FTunnel
// (TXT/NULL/A/AAAA/NS/CNAME/MX/SRV/DNSKEY/SVCB/HTTPS) and a raw UDP
// forwarder for the Xray DNSTT transport (DeemXray) share port 53;
// packets are demultiplexed by QNAME suffix, longest match first.

import (
	"bytes"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

const (
	rrA      = 1
	rrNS     = 2
	rrCNAME  = 5
	rrNULL   = 10
	rrMX     = 15
	rrTXT    = 16
	rrAAAA   = 28
	rrSRV    = 33
	rrDNSKEY = 48
	rrSVCB   = 64
	rrHTTPS  = 65
)

// modeQTypes lists QTYPEs a handler mode accepts. Answer RDATA is
// encoded per QTYPE by encodeAnswer.
func modeQTypes(mode string) map[uint16]bool {
	switch mode {
	case "hc", "auto":
		return map[uint16]bool{rrTXT: true, rrNULL: true, rrDNSKEY: true, rrSVCB: true, rrHTTPS: true}
	case "1": // HC TXT
		return map[uint16]bool{rrTXT: true}
	case "2": // HC NULL
		return map[uint16]bool{rrNULL: true}
	case "4": // HC FT (DNSKEY)
		return map[uint16]bool{rrDNSKEY: true}
	case "5": // HC RX (HTTPS)
		return map[uint16]bool{rrHTTPS: true}
	case "6": // HC VX (SVCB)
		return map[uint16]bool{rrSVCB: true}
	case "1f":
		return map[uint16]bool{rrTXT: true, rrNULL: true, rrA: true, rrAAAA: true,
			rrNS: true, rrCNAME: true, rrMX: true, rrSRV: true,
			rrSVCB: true, rrHTTPS: true}
	default: // upstream dnstt
		return map[uint16]bool{rrTXT: true}
	}
}

// payloadLimit caps downstream payload bytes for a QTYPE so the whole
// response stays within the MTU. Name-carrying types are small.
func payloadLimit(qtype uint16, maxEncoded int) int {
	switch qtype {
	case rrA:
		return 64
	case rrAAAA:
		return 256
	case rrNS, rrCNAME, rrMX, rrSRV:
		return 150
	default:
		return maxEncoded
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

// encodeAnswer builds Answer RRs carrying payload for the query type.
// Empty payload yields the same placeholder shapes the reference
// HC/1FTunnel servers return.
func encodeAnswer(name dns.Name, qtype, class uint16, mode string, payload []byte) []dns.RR {
	mk := func(data []byte) dns.RR {
		return dns.RR{Name: name, Type: qtype, Class: class, TTL: responseTTL, Data: data}
	}
	switch qtype {
	case rrTXT:
		return []dns.RR{mk(dns.EncodeRDataTXT(payload))}
	case rrNULL:
		return []dns.RR{mk(payload)}
	case rrDNSKEY:
		// flags=0, protocol=3, algorithm=253 (private), key = payload
		data := []byte{0, 0, 3, 253}
		data = append(data, []byte("\x06dnskey\x07eprodev\x03org\x00")...)
		data = append(data, payload...)
		return []dns.RR{mk(data)}
	case rrSVCB, rrHTTPS:
		// priority=1, target=root, private SvcParam 0xff00:
		// value = 0x01 marker + payload (empty: just the marker)
		v := payload
		if mode != "1f" {
			// HC wraps payload with a 0x01 marker byte.
			v = append([]byte{1}, payload...)
		}
		data := []byte{0, 1, 0, 0xff, 0x00, byte(len(v) >> 8), byte(len(v))}
		data = append(data, v...)
		return []dns.RR{mk(data)}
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
	case rrNS, rrCNAME:
		return []dns.RR{mk(encodeNameRData(payload))}
	case rrMX:
		return []dns.RR{mk(append([]byte{0, 0}, encodeNameRData(payload)...))}
	case rrSRV:
		return []dns.RR{mk(append([]byte{0, 0, 0, 0, 0, 0}, encodeNameRData(payload)...))}
	default:
		return []dns.RR{mk(dns.EncodeRDataTXT(payload))}
	}
}

// --- demultiplexing PacketConn ---

type rzHandler struct {
	name     string
	domain   dns.Name
	privkey  []byte
	upstream string
	routes   map[string]string // WS path -> host:port (xray-route)
	mode     string
	forward  string // raw UDP forward target (DNSTT Xray), if set
	queue    chan rzPacket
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
	return copy(p, pkt.buf), pkt.addr, nil
}
func (c *rzConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	capture("out", addr, p)
	c.mu.Lock()
	n, err := c.real.WriteTo(p, addr)
	c.mu.Unlock()
	dupComplete(c.real, c.mu, p)
	return n, err
}
func (c *rzConn) Close() error                       { return nil }
func (c *rzConn) LocalAddr() net.Addr                { return c.real.LocalAddr() }
func (c *rzConn) SetDeadline(t time.Time) error      { return nil }
func (c *rzConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *rzConn) SetWriteDeadline(t time.Time) error { return nil }

// --- duplicate query cache ---
// Real clients/resolvers send thousands of duplicate queries; the
// reference server answers duplicates with the identical response
// ("salinan query dijawab sama") instead of consuming fresh
// downstream packets for each copy.
type dupEntry struct {
	resp    []byte
	waiters []net.Addr
	expiry  time.Time
	done    bool
}

var dupCache = struct {
	sync.Mutex
	m map[string]*dupEntry
}{m: make(map[string]*dupEntry)}

func dupKey(msg *dns.Message) string {
	if len(msg.Question) != 1 {
		return ""
	}
	q := msg.Question[0]
	return fmt.Sprintf("%d/%d/%s", msg.ID, q.Type, q.Name.String())
}

// dupCheck returns true if the packet was a duplicate and has been
// handled (replayed or queued as waiter).
func dupCheck(real net.PacketConn, mu *sync.Mutex, key string, addr net.Addr) bool {
	if key == "" {
		return false
	}
	dupCache.Lock()
	defer dupCache.Unlock()
	now := time.Now()
	if len(dupCache.m) > 20000 {
		for k, e := range dupCache.m {
			if e.done && now.After(e.expiry) {
				delete(dupCache.m, k)
			}
		}
	}
	e, ok := dupCache.m[key]
	if ok && e.done && now.After(e.expiry) {
		delete(dupCache.m, key)
		ok = false
	}
	if !ok {
		dupCache.m[key] = &dupEntry{expiry: now.Add(30 * time.Second)}
		// If no response ever completes this entry (e.g. the Xray
		// DNSTT upstream drops the query), forget it after a while
		// so a later retry is forwarded/handled again instead of
		// being swallowed as a duplicate forever.
		time.AfterFunc(10*time.Second, func() {
			dupCache.Lock()
			if cur, ok := dupCache.m[key]; ok && !cur.done {
				delete(dupCache.m, key)
			}
			dupCache.Unlock()
		})
		return false
	}
	if e.done {
		resp := e.resp
		go func() {
			mu.Lock()
			real.WriteTo(resp, addr)
			mu.Unlock()
		}()
		return true
	}
	// Coalesce: duplicate copies arriving while the first query is
	// still in flight wait for the same response instead of each
	// consuming a fresh downstream packet / upstream query.
	if len(e.waiters) < 64 {
		e.waiters = append(e.waiters, addr)
	}
	return true
}

func dupComplete(real net.PacketConn, mu *sync.Mutex, buf []byte) {
	msg, err := dns.MessageFromWireFormat(buf)
	if err != nil {
		return
	}
	key := dupKey(&msg)
	if key == "" {
		return
	}
	dupCache.Lock()
	e, ok := dupCache.m[key]
	if !ok || e.done {
		dupCache.Unlock()
		return
	}
	e.done = true
	e.resp = append([]byte(nil), buf...)
	e.expiry = time.Now().Add(15 * time.Second)
	waiters := e.waiters
	e.waiters = nil
	dupCache.Unlock()
	for _, addr := range waiters {
		mu.Lock()
		real.WriteTo(buf, addr)
		mu.Unlock()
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

// demuxLoop reads the real UDP socket and routes each DNS packet to
// the handler whose domain is the longest suffix of the QNAME.
// Forward handlers relay raw to their UDP target and back.
func demuxLoop(real net.PacketConn, handlers []*rzHandler, mu *sync.Mutex) error {
	for {
		buf := make([]byte, 4096)
		n, addr, err := real.ReadFrom(buf)
		if err != nil {
			return err
		}
		buf = buf[:n]
		query, err := dns.MessageFromWireFormat(buf)
		if err != nil || len(query.Question) != 1 {
			continue
		}
		qname := query.Question[0].Name
		var best *rzHandler
		for _, h := range handlers {
			if _, ok := qname.TrimSuffix(h.domain); ok {
				if best == nil || len(h.domain) > len(best.domain) {
					best = h
				}
			}
		}
		if best == nil {
			continue
		}
		capture("in", addr, buf)
		// Duplicate cache/coalescing applies to every handler,
		// including the raw DNSTT Xray (DeemXray) forwarder:
		// resolver copies of the same query are answered with the
		// identical response instead of being forwarded to Xray
		// again and again, which floods the operator resolver and
		// drowns the real data ("bengong").
		if dupCheck(real, mu, dupKey(&query), addr) {
			continue
		}
		if best.forward != "" {
			forwardUDP(real, mu, best.forward, buf, addr)
			continue
		}
		select {
		case best.queue <- rzPacket{buf, addr}:
		default:
			log.Printf("%s: queue full, dropping query", best.name)
		}
	}
}

var fwdSessions = struct {
	sync.Mutex
	m map[string]*net.UDPConn
}{m: make(map[string]*net.UDPConn)}

// forwardUDP relays DNSTT Xray packets through a persistent UDP
// session per client address, like the old forwarder, instead of a
// fresh socket per packet.
func forwardUDP(real net.PacketConn, mu *sync.Mutex, target string, buf []byte, addr net.Addr) {
	key := addr.String() + "->" + target
	fwdSessions.Lock()
	conn, ok := fwdSessions.m[key]
	if !ok {
		ua, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			fwdSessions.Unlock()
			return
		}
		conn, err = net.DialUDP("udp", nil, ua)
		if err != nil {
			fwdSessions.Unlock()
			return
		}
		// ROODYZAIN: 4 MB kernel buffers (set 2 MB, Linux doubles it;
		// see main.go) so DNSTT responses from Xray are not dropped
		// in bursts, matching the 233 dnstt socket.
		conn.SetReadBuffer(2 << 20)
		conn.SetWriteBuffer(2 << 20)
		fwdSessions.m[key] = conn
		go func(conn *net.UDPConn, addr net.Addr, key string) {
			resp := make([]byte, 65535)
			for {
				conn.SetReadDeadline(time.Now().Add(180 * time.Second))
				n, err := conn.Read(resp)
				if err != nil {
					fwdSessions.Lock()
					if fwdSessions.m[key] == conn {
						delete(fwdSessions.m, key)
					}
					fwdSessions.Unlock()
					conn.Close()
					return
				}
				capture("out", addr, resp[:n])
				mu.Lock()
				real.WriteTo(resp[:n], addr)
				mu.Unlock()
				// Complete the duplicate-cache entry so coalesced
				// copies of this query get the identical response.
				dupComplete(real, mu, resp[:n])
			}
		}(conn, addr, key)
	}
	fwdSessions.Unlock()
	conn.Write(buf)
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
