package main

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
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
