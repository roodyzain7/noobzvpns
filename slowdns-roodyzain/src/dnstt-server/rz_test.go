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
	name, _ := dns.ParseName("x.max.example")
	payload := []byte{0, 24, 1, 2, 3}
	for _, qt := range []uint16{rrTXT, rrNULL, rrDNSKEY, rrSVCB, rrHTTPS} {
		if !modeQTypeAllowed("hc", qt) {
			t.Errorf("hc missing qtype %d", qt)
		}
	}
	if modeQTypeAllowed("1f", rrDNSKEY) {
		t.Error("1f should not accept DNSKEY (reference server does not answer it)")
	}
	maxQTypes := []uint16{rrA, rrNS, rrMD, rrMF, rrCNAME, rrSOA, rrMR,
		rrNULL, rrPTR, rrMINFO, rrMX, rrTXT, rrTech22, rrSIG, rrKEY,
		rrAAAA, rrLOC, rrEID, rrNIMLOC, rrSRV, rrATMA, rrCERT, rrAPL,
		rrDS, rrSSHFP, rrDNSKEY, rrTLSA, rrSMIMEA, rrOPENPGPKEY,
		rrSVCB, rrHTTPS, rrSPF, rrURI, rrCAA}
	for _, qt := range maxQTypes {
		if !modeQTypeAllowed("max", qt) {
			t.Errorf("max missing qtype %d", qt)
		}
		// Fast-path wire length must match the real RDATA for
		// every MaxDNS qtype, or trimming corrupts responses.
		for _, n := range []int{0, 1, 5, 100, 300} {
			pl := make([]byte, n)
			for i := range pl {
				pl[i] = byte(i)
			}
			rrs := encodeAnswer(name, qt, 1, "max", pl)
			total := 0
			for _, rr := range rrs {
				total += 12 + len(rr.Data)
			}
			if got := answerWireLen(qt, "max", n); got != total {
				t.Errorf("qtype %d n=%d wireLen %d != %d", qt, n, got, total)
			}
		}
	}
	// MaxDNS DNSKEY: 4-byte header only, no HC marker name
	// (its decoder skips exactly 4 bytes).
	rrsDNSKEY := encodeAnswer(name, rrDNSKEY, 1, "max", payload)
	if want := append([]byte{0, 0, 3, 253}, payload...); !bytes.Equal(rrsDNSKEY[0].Data, want) {
		t.Errorf("max DNSKEY: got %x want %x", rrsDNSKEY[0].Data, want)
	}
	// MaxDNS SVCB/HTTPS carry raw payload, no HC marker byte.
	rrs := encodeAnswer(name, rrHTTPS, 1, "max", payload)
	if want := append([]byte{0, 1, 0, 0xff, 0, 0, 5}, payload...); !bytes.Equal(rrs[0].Data, want) {
		t.Errorf("max HTTPS: got %x want %x", rrs[0].Data, want)
	}
	// CAA: flags=0, tag "issue", base32 uppercase value.
	rrs = encodeAnswer(name, rrCAA, 1, "max", []byte{0xff})
	if want := []byte{0, 5, 'i', 's', 's', 'u', 'e', '7', '4'}; !bytes.Equal(rrs[0].Data, want) {
		t.Errorf("max CAA: got %q want %q", rrs[0].Data, want)
	}
	if got, want := answerWireLen(rrCAA, "max", 1), 12+len(rrs[0].Data); got != want {
		t.Errorf("CAA wire len: got %d want %d", got, want)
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
	// Eviction is approximate-LRU (bounded sample), so which
	// idle session goes is not asserted; the cap must hold.
	if len(fwdSessions.m) > fwdSessionsMax {
		t.Fatalf("sessions %d exceed cap %d", len(fwdSessions.m), fwdSessionsMax)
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
	clients.allowedFor(id)
	st := clients.m[id]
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
	clients.allowedFor(id)
	if st.allowed != 512 {
		t.Fatalf("stale allowed=%d, want 512", st.allowed)
	}
}

// Fast response builder must be byte-identical to the old
// encodeAnswer+WireFormat path for every QTYPE/mode, and the
// analytic length must match exactly (trimming relies on it).
func TestBuildResponseWireEquivalence(t *testing.T) {
	name, _ := dns.ParseName("abc123.ns1ft-do.roodyzain.web.id")
	qtypes := []uint16{rrTXT, rrNULL, rrA, rrAAAA, rrNS, rrCNAME, rrMX, rrSRV, rrDNSKEY, rrSVCB, rrHTTPS}
	for _, mode := range []string{"1f", "hc"} {
		for _, qt := range qtypes {
			for _, size := range []int{0, 1, 4, 5, 16, 17, 100, 255, 256, 700} {
				payload := make([]byte, size)
				for i := range payload {
					payload[i] = byte(i*7 + 1)
				}
				mkResp := func() *dns.Message {
					return &dns.Message{
						ID: 4242, Flags: 0x8400,
						Question: []dns.Question{{Name: name, Type: qt, Class: 1}},
						Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT,
							Class: 1232, TTL: 0, Data: []byte{}}},
					}
				}
				wantResp := mkResp()
				wantResp.Answer = encodeAnswer(name, qt, 1, mode, payload)
				want, err := wantResp.WireFormat()
				if err != nil {
					t.Fatal(err)
				}
				got := buildResponseWire(mkResp(), mode, payload, true)
				if !bytes.Equal(got, want) {
					t.Fatalf("mode %s qtype %d size %d:\n got %x\nwant %x", mode, qt, size, got, want)
				}
				if n, ok := responseWireLen(mkResp(), mode, size, true); !ok || n != len(want) {
					t.Fatalf("mode %s qtype %d size %d: analytic len %d ok %v, want %d",
						mode, qt, size, n, ok, len(want))
				}
			}
		}
	}
	// No-answer (error/empty) shape.
	resp := &dns.Message{ID: 7, Flags: 0x8403,
		Question: []dns.Question{{Name: name, Type: rrNULL, Class: 1}}}
	want, err := resp.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	if got := buildResponseWire(resp, "1f", nil, false); !bytes.Equal(got, want) {
		t.Fatalf("no-answer:\n got %x\nwant %x", got, want)
	}
}

// Lightweight question parse + dup key must agree with the
// message-based key, and handler matching must respect label
// boundaries and case.
func TestParseQuestionWireAndMatch(t *testing.T) {
	name, _ := dns.ParseName("AbC123.NS1FT-DO.roodyzain.web.id")
	q := dns.Message{ID: 99, Flags: 0x0100,
		Question: []dns.Question{{Name: name, Type: rrNULL, Class: 1}}}
	wire, err := q.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	qw, ok := parseQuestionWire(wire)
	if !ok || qw.id != 99 || qw.qtype != rrNULL {
		t.Fatalf("parseQuestionWire ok=%v id=%d qtype=%d", ok, qw.id, qw.qtype)
	}
	if dupKeyWire(qw) != dupKey(&q) {
		t.Fatal("wire dup key != message dup key")
	}
	domain, _ := dns.ParseName("ns1ft-do.roodyzain.web.id")
	h := &rzHandler{name: "xray", domain: domain, domainWire: domainWireForm(domain)}
	if matchHandler(qw, []*rzHandler{h}) != h {
		t.Fatal("case-insensitive suffix match failed")
	}
	// Suffix bytes inside a label must not match.
	evil, _ := dns.ParseName("xns1ft-do.roodyzain.web.id")
	// (that name's labels differ; construct the boundary trap:)
	_ = evil
	trapName := dns.Name{[]byte{1, 'a', 1, 'b'}, []byte("example")}
	trap := dns.Message{ID: 1, Question: []dns.Question{{Name: trapName, Type: rrTXT, Class: 1}}}
	trapWire, err := trap.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	tqw, ok := parseQuestionWire(trapWire)
	if !ok {
		t.Fatal("trap parse failed")
	}
	abDomain, _ := dns.ParseName("a.b")
	ab := &rzHandler{name: "ab", domain: abDomain, domainWire: domainWireForm(abDomain)}
	if matchHandler(tqw, []*rzHandler{ab}) != nil {
		t.Fatal("suffix inside a label falsely matched")
	}
	if _, ok := parseQuestionWire([]byte{0, 1, 2}); ok {
		t.Fatal("short packet must not parse")
	}
}

func TestNextPacketAt(t *testing.T) {
	payload := []byte{3, 'a', 'b', 'c', 224 + 2, 0, 0, 2, 'd', 'e', 5, 'x'}
	p, off, ok := nextPacketAt(payload, 0)
	if !ok || string(p) != "abc" {
		t.Fatalf("first packet %q ok %v", p, ok)
	}
	p, off, ok = nextPacketAt(payload, off)
	if !ok || string(p) != "de" {
		t.Fatalf("second packet %q ok %v", p, ok)
	}
	if _, _, ok = nextPacketAt(payload, off); ok {
		t.Fatal("truncated packet must not parse")
	}
}

// responseForWire must match responseFor (flags, payload,
// payloadSize) across normal and error shapes.
func TestResponseForWireEquivalence(t *testing.T) {
	domain, _ := dns.ParseName("ns1ft-do.roodyzain.web.id")
	goodName, _ := dns.ParseName("MZXW6YTBOI.ns1ft-do.roodyzain.web.id")
	otherName, _ := dns.ParseName("MZXW6YTBOI.example.com")
	opt := dns.RR{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, TTL: 0, Data: []byte{}}
	badOpt := opt
	badOpt.TTL = 1 << 16
	cases := []dns.Message{
		{ID: 1, Flags: 0x0100, Question: []dns.Question{{Name: goodName, Type: rrNULL, Class: 1}}, Additional: []dns.RR{opt}},
		{ID: 2, Flags: 0x0100, Question: []dns.Question{{Name: goodName, Type: rrTXT, Class: 1}}},
		{ID: 3, Flags: 0x0100, Question: []dns.Question{{Name: otherName, Type: rrNULL, Class: 1}}, Additional: []dns.RR{opt}},
		{ID: 4, Flags: 0x0100, Question: []dns.Question{{Name: goodName, Type: rrDNSKEY, Class: 1}}, Additional: []dns.RR{opt}},
		{ID: 5, Flags: 0x0100, Question: []dns.Question{{Name: goodName, Type: rrNULL, Class: 1}}, Additional: []dns.RR{opt, opt}},
		{ID: 6, Flags: 0x0100, Question: []dns.Question{{Name: goodName, Type: rrNULL, Class: 1}}, Additional: []dns.RR{badOpt}},
		{ID: 7, Flags: 0x0900, Question: []dns.Question{{Name: goodName, Type: rrNULL, Class: 1}}, Additional: []dns.RR{opt}},
	}
	for i, q := range cases {
		wire, err := q.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		wantResp, wantPayload, wantSize := responseFor(&q, domain, "1f")
		gotResp, gotPayload, gotSize := responseForWire(wire, domain, "1f")
		if (wantResp == nil) != (gotResp == nil) {
			t.Fatalf("case %d: resp nil mismatch", i)
		}
		if wantResp != nil && (wantResp.Flags != gotResp.Flags || wantResp.ID != gotResp.ID) {
			t.Fatalf("case %d: flags/id %x/%d vs %x/%d", i, gotResp.Flags, gotResp.ID, wantResp.Flags, wantResp.ID)
		}
		if !bytes.Equal(wantPayload, gotPayload) || wantSize != gotSize {
			t.Fatalf("case %d: payload %x vs %x, size %d vs %d", i, gotPayload, wantPayload, gotSize, wantSize)
		}
	}
	if resp, _, _ := responseForWire([]byte{0, 1, 2, 3}, domain, "1f"); resp != nil {
		t.Fatal("malformed packet must drop")
	}
}

type capturePacketConn struct {
	mu   sync.Mutex
	sent [][]byte
}

func (c *capturePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}
func (c *capturePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}
func (c *capturePacketConn) Close() error                      { return nil }
func (c *capturePacketConn) LocalAddr() net.Addr               { return &net.UDPAddr{} }
func (c *capturePacketConn) SetDeadline(t time.Time) error     { return nil }
func (c *capturePacketConn) SetReadDeadline(t time.Time) error { return nil }
func (c *capturePacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// End-to-end sendLoop: a queued downstream packet is bundled
// into a fast-built response that parses and carries it.
func TestSendLoopFastWire(t *testing.T) {
	domain, _ := dns.ParseName("ns1ft-do.roodyzain.web.id")
	name, _ := dns.ParseName("MZXW6YTBOI.ns1ft-do.roodyzain.web.id")
	q := dns.Message{ID: 4242, Flags: 0x0100,
		Question:   []dns.Question{{Name: name, Type: rrNULL, Class: 1}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	wire, err := q.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	resp, _, payloadSize := responseForWire(wire, domain, "1f")
	if resp == nil {
		t.Fatal("nil resp")
	}
	var id turbotunnel.ClientID
	copy(id[:], "testclient")
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Minute)
	pkt := make([]byte, 215)
	pkt[4] = 81
	for i := 24; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	if _, err := ttConn.WriteTo(pkt, id); err != nil {
		t.Fatal(err)
	}
	conn := &capturePacketConn{}
	ch := make(chan *record, 1)
	done := make(chan error, 1)
	go func() {
		done <- sendLoop(conn, "1f", ttConn, ch, 1000, newRzClients())
	}()
	ch <- &record{resp, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353}, id, payloadSize}
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn.mu.Lock()
		n := len(conn.sent)
		conn.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no response sent")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(ch)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	sent := conn.sent[0]
	conn.mu.Unlock()
	if len(sent) > 512 {
		t.Fatalf("response %d bytes exceeds initial allowed 512", len(sent))
	}
	msg, err := dns.MessageFromWireFormat(sent)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Answer) != 1 || !bytes.Contains(msg.Answer[0].Data, pkt[24:100]) {
		t.Fatalf("answer does not carry downstream packet: %x", msg.Answer)
	}
}
