package main

import (
	"bytes"
	"testing"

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
