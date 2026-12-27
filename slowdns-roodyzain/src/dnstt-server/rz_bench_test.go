package main

import (
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func benchQuery(b *testing.B) (dns.Message, []byte, dns.Name) {
	b.Helper()
	domain, err := dns.ParseName("ns1ft-do.roodyzain.web.id")
	if err != nil {
		b.Fatal(err)
	}
	prefix := strings.Repeat("A", 63) + "." + strings.Repeat("B", 63) + "." + strings.Repeat("C", 40)
	name, err := dns.ParseName(prefix + ".ns1ft-do.roodyzain.web.id")
	if err != nil {
		b.Fatal(err)
	}
	q := dns.Message{
		ID:       4242,
		Flags:    0x0100,
		Question: []dns.Question{{Name: name, Type: rrNULL, Class: 1}},
		Additional: []dns.RR{{
			Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, TTL: 0, Data: []byte{},
		}},
	}
	wire, err := q.WireFormat()
	if err != nil {
		b.Fatal(err)
	}
	return q, wire, domain
}

func BenchmarkParseQuery(b *testing.B) {
	_, wire, _ := benchQuery(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := dns.MessageFromWireFormat(wire); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkResponseFor(b *testing.B) {
	q, _, domain := benchQuery(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, payload, _ := responseFor(&q, domain, "1f")
		if resp == nil || len(payload) == 0 {
			b.Fatal("empty response")
		}
	}
}

func BenchmarkDupKey(b *testing.B) {
	q, _, _ := benchQuery(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if dupKey(&q) == "" {
			b.Fatal("empty key")
		}
	}
}

func BenchmarkParseQuestionWireDupKey(b *testing.B) {
	_, wire, _ := benchQuery(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		qw, ok := parseQuestionWire(wire)
		if !ok || dupKeyWire(qw) == "" {
			b.Fatal("parse/key failed")
		}
	}
}

func benchBundle() [][]byte {
	bundle := make([][]byte, 6)
	for i := range bundle {
		p := make([]byte, 215)
		for j := range p {
			p[j] = byte(i + j)
		}
		bundle[i] = p
	}
	return bundle
}

func BenchmarkBuildWire(b *testing.B) {
	q, _, _ := benchQuery(b)
	bundle := benchBundle()
	framedLen := 0
	for _, p := range bundle {
		framedLen += 2 + len(p)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp := q
		resp.Flags = 0x8400
		wire := buildResponseWire(&resp, "1f", frameBundle(bundle, framedLen), true)
		if len(wire) == 0 {
			b.Fatal("empty wire")
		}
	}
}

func BenchmarkTrimBundleAnalytic(b *testing.B) {
	q, _, _ := benchQuery(b)
	bundle := benchBundle()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp := q
		resp.Flags = 0x8400
		kept := bundle
		framedLen := 0
		for _, p := range kept {
			framedLen += 2 + len(p)
		}
		for len(kept) > 1 {
			wireLen, ok := responseWireLen(&resp, "1f", framedLen, true)
			if !ok || wireLen <= 512 {
				break
			}
			framedLen -= 2 + len(kept[len(kept)-1])
			kept = kept[:len(kept)-1]
		}
		wire := buildResponseWire(&resp, "1f", frameBundle(kept, framedLen), true)
		if len(wire) == 0 || len(wire) > 512 {
			b.Fatalf("wire %d bytes", len(wire))
		}
	}
}

func BenchmarkResponseForWire(b *testing.B) {
	_, wire, domain := benchQuery(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, payload, _ := responseForWire(wire, domain, "1f")
		if resp == nil || len(payload) == 0 {
			b.Fatal("empty response")
		}
	}
}
