package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func TestEncodeAnswer(t *testing.T) {
	name, _ := dns.ParseName("x.slow.example")
	payload := []byte{0, 24, 1, 2, 3}
	cases := []struct {
		qtype uint16
		mode  string
		want  []byte
	}{
		{rrNULL, "hc", payload},
		{rrDNSKEY, "hc", append([]byte{0, 0, 3, 253}, append([]byte("\x06dnskey\x07eprodev\x03org\x00"), payload...)...)},
		{rrHTTPS, "hc", append([]byte{0, 1, 0, 0xff, 0, 0, 6, 1}, payload...)},
		{rrHTTPS, "1f", append([]byte{0, 1, 0, 0xff, 0, 0, 5}, payload...)},
	}
	for _, c := range cases {
		rrs := encodeAnswer(name, c.qtype, 1, c.mode, payload)
		if len(rrs) != 1 || !bytes.Equal(rrs[0].Data, c.want) {
			t.Errorf("qtype %d mode %s: got %x want %x", c.qtype, c.mode, rrs[0].Data, c.want)
		}
	}
	if rrs := encodeAnswer(name, rrA, 1, "1f", nil); !bytes.Equal(rrs[0].Data, []byte{0, 0, 0, 0}) {
		t.Errorf("A empty: %x", rrs[0].Data)
	}
}

func TestModeQTypes(t *testing.T) {
	for _, qt := range []uint16{rrTXT, rrNULL, rrDNSKEY, rrSVCB, rrHTTPS} {
		if !modeQTypes("hc")[qt] {
			t.Errorf("hc missing qtype %d", qt)
		}
	}
	if modeQTypes("1f")[rrDNSKEY] {
		t.Error("1f should not accept DNSKEY (reference server does not answer it)")
	}
}

func TestPeekRoute(t *testing.T) {
	routes := map[string]string{"/vless": "127.0.0.1:10090"}
	if got := peekRoute([]byte("GET /vless HTTP/1.1\r\n"), routes, "fb"); got != "127.0.0.1:10090" {
		t.Errorf("got %s", got)
	}
	if got := peekRoute([]byte("SSH-2.0-client\r\n"), routes, "fb"); got != "fb" {
		t.Errorf("got %s", got)
	}
}

type fakePacketConn struct {
	mu   sync.Mutex
	sent []string
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	f.sent = append(f.sent, addr.String())
	f.mu.Unlock()
	return len(p), nil
}
func (f *fakePacketConn) Close() error                      { return nil }
func (f *fakePacketConn) LocalAddr() net.Addr               { return &net.UDPAddr{} }
func (f *fakePacketConn) SetDeadline(t time.Time) error     { return nil }
func (f *fakePacketConn) SetReadDeadline(t time.Time) error { return nil }
func (f *fakePacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// Duplicate queries on the DNSTT forward path coalesce: the first
// copy is forwarded, copies while in flight wait, and all waiters
// receive the identical response when it completes. A copy after
// completion is replayed from cache, not forwarded again.
func TestDupCoalesce(t *testing.T) {
	name, _ := dns.ParseName("abc.dnstt.example")
	q := dns.Message{ID: 4242, Question: []dns.Question{{Name: name, Type: rrNULL, Class: 1}}}
	key := dupKey(&q)
	if key == "" {
		t.Fatal("empty dup key")
	}
	dupCache.Lock()
	delete(dupCache.m, key)
	dupCache.Unlock()

	real := &fakePacketConn{}
	var mu sync.Mutex
	a1 := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1111}
	a2 := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 2222}
	a3 := &net.UDPAddr{IP: net.ParseIP("192.0.2.3"), Port: 3333}

	if dupCheck(real, &mu, key, a1) {
		t.Fatal("first query must not be a duplicate")
	}
	if !dupCheck(real, &mu, key, a2) {
		t.Fatal("in-flight copy must coalesce as duplicate")
	}
	resp := dns.Message{ID: 4242, Flags: 0x8400,
		Question: []dns.Question{{Name: name, Type: rrNULL, Class: 1}},
		Answer:   []dns.RR{{Name: name, Type: rrNULL, Class: 1, TTL: 60, Data: []byte{1, 2, 3}}}}
	wire, err := resp.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	dupComplete(real, &mu, wire)
	real.mu.Lock()
	sent := append([]string(nil), real.sent...)
	real.mu.Unlock()
	if len(sent) != 1 || sent[0] != a2.String() {
		t.Fatalf("waiter should get the response once, got %v", sent)
	}
	if !dupCheck(real, &mu, key, a3) {
		t.Fatal("copy after completion must replay from cache")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		real.mu.Lock()
		n := len(real.sent)
		real.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cached replay not sent, sent=%v", real.sent)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The duplicate cache must stay bounded no matter how many unique
// queries arrive (23 Dec 2026 RAM leak).
func TestDupCacheCap(t *testing.T) {
	dupCache.Lock()
	saved := dupCache.m
	dupCache.m = make(map[string]*dupEntry)
	dupCache.Unlock()
	defer func() {
		dupCache.Lock()
		dupCache.m = saved
		dupCache.Unlock()
	}()
	real := &fakePacketConn{}
	var mu sync.Mutex
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1111}
	for i := 0; i < dupCacheMax+5000; i++ {
		key := string(rune(i)) + "/10/x.dnstt.example"
		if dupCheck(real, &mu, key, addr) {
			t.Fatalf("unique query %d reported duplicate", i)
		}
	}
	dupCache.Lock()
	n := len(dupCache.m)
	dupCache.Unlock()
	if n > dupCacheMax {
		t.Fatalf("dup cache grew to %d, cap %d", n, dupCacheMax)
	}
}

type fakeFwdConn struct{ closed bool }

func (f *fakeFwdConn) Read(p []byte) (int, error)        { return 0, net.ErrClosed }
func (f *fakeFwdConn) Write(p []byte) (int, error)       { return len(p), nil }
func (f *fakeFwdConn) Close() error                      { f.closed = true; return nil }
func (f *fakeFwdConn) SetReadDeadline(t time.Time) error { return nil }

// Forward sessions must stay bounded with oldest-first eviction,
// however many distinct resolver source addresses appear.
func TestFwdSessionsCap(t *testing.T) {
	oldDial := fwdDial
	fwdDial = func(target string) (fwdConn, error) { return &fakeFwdConn{}, nil }
	defer func() { fwdDial = oldDial }()
	fwdSessions.Lock()
	saved := fwdSessions.m
	fwdSessions.m = make(map[string]*fwdSession)
	fwdSessions.Unlock()
	defer func() {
		fwdSessions.Lock()
		fwdSessions.m = saved
		fwdSessions.Unlock()
	}()

	now := time.Now()
	var firstEvicted []fwdConn
	for i := 0; i < fwdSessionsMax+100; i++ {
		key := net.JoinHostPort("192.0.2.1", string(rune(10000+i))) + "->127.0.0.1:5353"
		fwdSessions.Lock()
		_, created, evicted, err := fwdGet(key, "127.0.0.1:5353", now.Add(time.Duration(i)*time.Second))
		fwdSessions.Unlock()
		if err != nil || !created {
			t.Fatalf("session %d: created=%v err=%v", i, created, err)
		}
		if i == fwdSessionsMax {
			firstEvicted = evicted
		}
		for _, c := range evicted {
			c.Close()
		}
	}
	fwdSessions.Lock()
	n := len(fwdSessions.m)
	fwdSessions.Unlock()
	if n > fwdSessionsMax {
		t.Fatalf("fwd sessions grew to %d, cap %d", n, fwdSessionsMax)
	}
	if len(firstEvicted) != 1 {
		t.Fatalf("expected 1 eviction at cap, got %d", len(firstEvicted))
	}
}

// Eviction must skip a session whose response is still pending:
// dropping it loses the HC poll response and the client times out
// (noob, 25 Dec 2026). The next-oldest idle session goes instead.
func TestFwdEvictionSkipsPending(t *testing.T) {
	oldDial := fwdDial
	fwdDial = func(target string) (fwdConn, error) { return &fakeFwdConn{}, nil }
	defer func() { fwdDial = oldDial }()
	fwdSessions.Lock()
	saved := fwdSessions.m
	fwdSessions.m = make(map[string]*fwdSession)
	fwdSessions.Unlock()
	defer func() {
		fwdSessions.Lock()
		fwdSessions.m = saved
		fwdSessions.Unlock()
	}()

	now := time.Now()
	keys := make([]string, 0, fwdSessionsMax)
	for i := 0; i < fwdSessionsMax; i++ {
		key := net.JoinHostPort("192.0.2.1", string(rune(10000+i))) + "->127.0.0.1:5353"
		keys = append(keys, key)
		fwdSessions.Lock()
		_, _, _, err := fwdGet(key, "127.0.0.1:5353", now.Add(time.Duration(i)*time.Second))
		fwdSessions.Unlock()
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
	}
	// Oldest session is still waiting for its response.
	fwdSessions.Lock()
	fwdSessions.m[keys[0]].pending = 1
	_, _, evicted, err := fwdGet("192.0.2.2:1->127.0.0.1:5353", "127.0.0.1:5353", now.Add(time.Hour))
	_, oldestAlive := fwdSessions.m[keys[0]]
	_, secondAlive := fwdSessions.m[keys[1]]
	fwdSessions.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(evicted) != 1 {
		t.Fatalf("expected 1 eviction, got %d", len(evicted))
	}
	if !oldestAlive {
		t.Fatal("pending session was evicted")
	}
	if secondAlive {
		t.Fatal("oldest idle session should have been evicted")
	}
}

// A falsely proven large response size must decay back to 512 on
// repeated stalls, never lock the session into a blackhole.
func TestDecayOnStall(t *testing.T) {
	now := time.Now()
	st := &rzClientState{allowed: 1232, proven: 1232, lastSent: 1232, lastProgress: now.Add(-time.Second)}
	if decayOnStall(st, now) {
		t.Fatal("no decay while ACKs are progressing")
	}
	// Repeated stalls decay gently: 7/8, 3/4, 2/3, then floor.
	for _, want := range []int{1078, 808, 538, 512} {
		now = now.Add(4 * time.Second)
		st.lastProgress = now.Add(-6 * time.Second)
		if !decayOnStall(st, now) || st.allowed != want || st.proven != want-growthStep {
			t.Fatalf("decay: allowed=%d proven=%d want %d", st.allowed, st.proven, want)
		}
	}
	st.lastProgress = now.Add(-time.Minute)
	if decayOnStall(st, now) {
		t.Fatal("no decay below 512")
	}
}

func TestCapAllowedEDNS(t *testing.T) {
	if got := capAllowed(1232, 512); got != 512 {
		t.Fatalf("no-EDNS cap: got %d want 512", got)
	}
	if got := capAllowed(1232, 4096); got != 1232 {
		t.Fatalf("large EDNS: got %d want 1232", got)
	}
	if got := capAllowed(512, 1232); got != 512 {
		t.Fatalf("adaptive below EDNS: got %d want 512", got)
	}
}

// responseFor reports the advertised payload size: 512 without
// EDNS, the EDNS class with it.
func TestResponseForPayloadSize(t *testing.T) {
	domain, _ := dns.ParseName("x1ft.example")
	name, _ := dns.ParseName("aaaa.x1ft.example")
	q := &dns.Message{ID: 1, Question: []dns.Question{{Name: name, Type: rrTXT, Class: 1}}}
	if _, _, ps := responseFor(q, domain, "1f"); ps != 512 {
		t.Fatalf("without EDNS: got %d want 512", ps)
	}
	q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232}}
	if _, _, ps := responseFor(q, domain, "1f"); ps != 1232 {
		t.Fatalf("with EDNS: got %d want 1232", ps)
	}
}

// Streaming fix (25 Dec 2026): payload limit uses the actual
// question length, so a typical ~150-byte name packs far more
// per response than the old worst-case-255 limit, especially at
// the 512 floor.
func TestPayloadLimitFor(t *testing.T) {
	if got := payloadLimitFor(rrSVCB, 1232, 150); got < 950 {
		t.Errorf("SVCB 1232 q150: got %d, want >=950", got)
	}
	if got := payloadLimitFor(rrSVCB, 512, 150); got < 300 {
		t.Errorf("SVCB 512 q150: got %d, want >=300", got)
	}
	if got := payloadLimitFor(rrSVCB, 1232, 259); got >= payloadLimitFor(rrSVCB, 1232, 150) {
		t.Errorf("longer question must pack less, got %d", got)
	}
	if got := payloadLimitFor(rrAAAA, 1232, 150); got <= 256 {
		t.Errorf("AAAA cap should exceed old fixed 256, got %d", got)
	}
	if got := payloadLimitFor(rrA, 1232, 150); got <= 64 {
		t.Errorf("A cap should exceed old fixed 64, got %d", got)
	}
}

// Overflowed bundles trim from the end and keep order, instead
// of being answered empty with every segment lost.
func TestTrimBundle(t *testing.T) {
	pkts := [][]byte{{1}, {2}, {3}, {4}}
	wireLen := func(p [][]byte) int { return 100 + 200*len(p) }
	kept, dropped := trimBundle(pkts, 512, wireLen)
	if len(kept) != 2 || len(dropped) != 2 || dropped[0][0] != 3 || dropped[1][0] != 4 {
		t.Fatalf("kept %v dropped %v", kept, dropped)
	}
	kept, dropped = trimBundle(pkts[:1], 512, wireLen)
	if len(kept) != 1 || len(dropped) != 0 {
		t.Fatalf("single packet must be kept, kept %v dropped %v", kept, dropped)
	}
	kept, dropped = trimBundle(pkts, 2000, wireLen)
	if len(kept) != 4 || len(dropped) != 0 {
		t.Fatalf("fitting bundle must stay whole, kept %v dropped %v", kept, dropped)
	}
}

// Size proof: a dropped large response must not be proven by a
// later small retransmit unblocking una (ping jalan, internet
// mati oscillation, 25 Dec 2026), and probation after a decay
// must cap regrowth.
func TestSizeProofAndProbation(t *testing.T) {
	kcpPkt := func(cmd byte, sn, una uint32) []byte {
		p := make([]byte, 24)
		p[4] = cmd
		binary.LittleEndian.PutUint32(p[12:16], sn)
		binary.LittleEndian.PutUint32(p[16:20], una)
		return p
	}
	clients := newRzClients()
	var id turbotunnel.ClientID
	copy(id[:], "testclient")
	st := clients.get(id)
	// Large response carrying sn 10 dropped by resolver; small
	// retransmit of sn 10 (512 bytes) gets through, una -> 11.
	clients.recordSent(id, [][]byte{kcpPkt(81, 10, 0)}, 1232)
	clients.recordSent(id, [][]byte{kcpPkt(81, 10, 0)}, 512)
	clients.noteUna(id, kcpPkt(82, 0, 10)) // init
	clients.noteUna(id, kcpPkt(82, 0, 11))
	if st.proven != 512 {
		t.Fatalf("proven=%d, want 512 (small retransmit must not prove 1232)", st.proven)
	}
	if st.allowed > 512+growthStep {
		t.Fatalf("allowed=%d regrew past proven+growthStep", st.allowed)
	}
	// A genuinely delivered large response does prove its size.
	clients.recordSent(id, [][]byte{kcpPkt(81, 11, 0)}, 1100)
	clients.noteUna(id, kcpPkt(82, 0, 12))
	if st.proven != 1100 {
		t.Fatalf("proven=%d, want 1100", st.proven)
	}
	// After a decay, probation caps regrowth even if una advances.
	st.allowed, st.proven = 1232, 1232
	st.lastProgress = time.Now().Add(-6 * time.Second)
	if !decayOnStall(st, time.Now()) || st.allowed != 1078 {
		t.Fatalf("decay allowed=%d, want 1078", st.allowed)
	}
	clients.recordSent(id, [][]byte{kcpPkt(81, 12, 0)}, 900)
	clients.noteUna(id, kcpPkt(82, 0, 13))
	if st.allowed > 1078 {
		t.Fatalf("allowed=%d regrew during probation, want <=1078", st.allowed)
	}
	// Regression 26 Dec 2026: after a decay, a ping-sized
	// retransmit advancing una must not restore 1232, and stall
	// history must not be forgiven by that small progress.
	st.allowed, st.proven, st.stalls = 1232, 1040, 0
	st.lastProgress = time.Now().Add(-6 * time.Second)
	st.lastDecay = time.Time{}
	if !decayOnStall(st, time.Now()) || st.allowed != 1078 {
		t.Fatalf("decay allowed=%d, want 1078", st.allowed)
	}
	clients.recordSent(id, [][]byte{kcpPkt(81, 13, 0)}, 512)
	clients.noteUna(id, kcpPkt(82, 0, 14))
	if st.proven != 512 || st.allowed > 512+growthStep {
		t.Fatalf("ping ACK restored size: proven=%d allowed=%d", st.proven, st.allowed)
	}
	if st.stalls != 1 {
		t.Fatalf("stalls=%d, want 1 (not forgiven by ping)", st.stalls)
	}
	// Stale state resets to fresh-session size.
	st.lastSeen = time.Now().Add(-2 * time.Minute)
	st.allowed, st.proven = 1232, 1040
	clients.get(id)
	if st.allowed != 512 {
		t.Fatalf("stale allowed=%d, want 512", st.allowed)
	}
}
