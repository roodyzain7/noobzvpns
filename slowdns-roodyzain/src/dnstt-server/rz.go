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
	case rrNS, rrCNAME:
		// base32 name encoding: 5 payload per 8 chars + suffix.
		return room*5/8 - 16
	case rrMX:
		return room*5/8 - 18
	case rrSRV:
		return room*5/8 - 22
	case rrDNSKEY:
		return room - 21
	case rrSVCB, rrHTTPS:
		return room - 8
	case rrTXT:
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
	dupSweepOnce.Do(func() { go dupSweepLoop() })
	dupCache.Lock()
	defer dupCache.Unlock()
	now := time.Now()
	e, ok := dupCache.m[key]
	if ok && e.done && now.After(e.expiry) {
		delete(dupCache.m, key)
		ok = false
	}
	if !ok {
		if len(dupCache.m) >= dupCacheMax {
			// Cache full: handle this query normally without
			// caching it, rather than growing without bound.
			return false
		}
		dupCache.m[key] = &dupEntry{created: now, expiry: now.Add(30 * time.Second)}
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
	e.expiry = time.Now().Add(4 * time.Second)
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
// Four concurrent readers drain the socket: with one reader the
// 416 KB kernel buffer overflowed under resolver query bursts
// (4.27M socket drops in ~8 h on noob, 87k on 233, 26 Dec 2026)
// while CPU sat idle, losing KCP segments en masse. Draining
// faster beats a bigger buffer, which only queues stale queries
// (the 4 MB buffer felt heavier on the phone, 22 Dec 2026).
// net.UDPConn ReadFrom is safe for concurrent use; KCP tolerates
// the slight query reordering.
func demuxLoop(real net.PacketConn, handlers []*rzHandler, mu *sync.Mutex) error {
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { errCh <- demuxWorker(real, handlers, mu) }()
	}
	return <-errCh
}

func demuxWorker(real net.PacketConn, handlers []*rzHandler, mu *sync.Mutex) error {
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
		// Queue an exact-size copy: retaining the 4096-byte read
		// buffer per queued packet wastes memory when queues fill.
		pkt := make([]byte, n)
		copy(pkt, buf)
		select {
		case best.queue <- rzPacket{pkt, addr}:
		default:
			log.Printf("%s: queue full, dropping query", best.name)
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
// evicting the least recently used sessions beyond the cap.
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
		for k, s := range fwdSessions.m {
			if k == key {
				continue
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
func forwardUDP(real net.PacketConn, mu *sync.Mutex, target string, buf []byte, addr net.Addr) {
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
				mu.Lock()
				real.WriteTo(resp[:n], addr)
				mu.Unlock()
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
