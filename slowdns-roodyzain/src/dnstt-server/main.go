// dnstt-server is the server end of a DNS tunnel.
//
// Usage:
//
//	dnstt-server -gen-key [-privkey-file PRIVKEYFILE] [-pubkey-file PUBKEYFILE]
//	dnstt-server -udp ADDR [-privkey PRIVKEY|-privkey-file PRIVKEYFILE] DOMAIN UPSTREAMADDR
//
// Example:
//
//	dnstt-server -gen-key -privkey-file server.key -pubkey-file server.pub
//	dnstt-server -udp :53 -privkey-file server.key t.example.com 127.0.0.1:8000
//
// To generate a persistent server private key, first run with the -gen-key
// option. By default the generated private and public keys are printed to
// standard output. To save them to files instead, use the -privkey-file and
// -pubkey-file options.
//
//	dnstt-server -gen-key
//	dnstt-server -gen-key -privkey-file server.key -pubkey-file server.pub
//
// You can give the server's private key as a file or as a hex string.
//
//	-privkey-file server.key
//	-privkey 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
//
// The -udp option controls the address that will listen for incoming DNS
// queries.
//
// The -mtu option controls the maximum size of response UDP payloads.
// Queries that do not advertise requester support for responses of at least
// this size at least this size will be responded to with a FORMERR. The default
// value is maxUDPPayload.
//
// DOMAIN is the root of the DNS zone reserved for the tunnel. See README for
// instructions on setting it up.
//
// UPSTREAMADDR is the TCP address to which incoming tunnelled streams will be
// forwarded.
package main

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	// smux streams will be closed after this much time without receiving data.
	idleTimeout = 2 * time.Minute

	// How to set the TTL field in Answer resource records.
	// TTL 0: tunnel responses must never be cached by a resolver;
	// a cached poll response starves downstream while small new
	// queries (ping) still get through (26 Dec 2026).
	responseTTL = 0

	// How long we may wait for downstream data before sending an empty
	// response. If another query comes in while we are waiting, we'll send
	// an empty response anyway and restart the delay timer for the next
	// response.
	//
	// This number should be less than 2 seconds, which in 2019 was reported
	// to be the query timeout of the Quad9 DoH server.
	// https://dnsencryption.info/imc19-doe.html Section 4.2, Finding 2.4
	maxResponseDelay = 1 * time.Second

	// How long to wait for a TCP connection to upstream to be established.
	upstreamDialTimeout = 30 * time.Second
)

var (
	// We don't send UDP payloads larger than this, in an attempt to avoid
	// network-layer fragmentation. 1280 is the minimum IPv6 MTU, 40 bytes
	// is the size of an IPv6 header (though without any extension headers),
	// and 8 bytes is the size of a UDP header.
	//
	// Control this value with the -mtu command-line option.
	//
	// https://dnsflagday.net/2020/#message-size-considerations
	// "An EDNS buffer size of 1232 bytes will avoid fragmentation on nearly
	// all current networks."
	//
	// On 2020-04-19, the Quad9 resolver was seen to have a UDP payload size
	// of 1232. Cloudflare's was 1452, and Google's was 4096.
	maxUDPPayload = 1280 - 40 - 8
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// generateKeypair generates a private key and the corresponding public key. If
// privkeyFilename and pubkeyFilename are respectively empty, it prints the
// corresponding key to standard output; otherwise it saves the key to the given
// file name. The private key is saved with mode 0400 and the public key is
// saved with 0666 (before umask). In case of any error, it attempts to delete
// any files it has created before returning.
func generateKeypair(privkeyFilename, pubkeyFilename string) (err error) {
	// Filenames to delete in case of error (avoid leaving partially written
	// files).
	var toDelete []string
	defer func() {
		for _, filename := range toDelete {
			fmt.Fprintf(os.Stderr, "deleting partially written file %s\n", filename)
			if closeErr := os.Remove(filename); closeErr != nil {
				fmt.Fprintf(os.Stderr, "cannot remove %s: %v\n", filename, closeErr)
				if err == nil {
					err = closeErr
				}
			}
		}
	}()

	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		return err
	}
	pubkey := noise.PubkeyFromPrivkey(privkey)

	if privkeyFilename != "" {
		// Save the privkey to a file.
		f, err := os.OpenFile(privkeyFilename, os.O_RDWR|os.O_CREATE, 0400)
		if err != nil {
			return err
		}
		toDelete = append(toDelete, privkeyFilename)
		err = noise.WriteKey(f, privkey)
		if err2 := f.Close(); err == nil {
			err = err2
		}
		if err != nil {
			return err
		}
	}

	if pubkeyFilename != "" {
		// Save the pubkey to a file.
		f, err := os.Create(pubkeyFilename)
		if err != nil {
			return err
		}
		toDelete = append(toDelete, pubkeyFilename)
		err = noise.WriteKey(f, pubkey)
		if err2 := f.Close(); err == nil {
			err = err2
		}
		if err != nil {
			return err
		}
	}

	// All good, allow the written files to remain.
	toDelete = nil

	if privkeyFilename != "" {
		fmt.Printf("privkey written to %s\n", privkeyFilename)
	} else {
		fmt.Printf("privkey %x\n", privkey)
	}
	if pubkeyFilename != "" {
		fmt.Printf("pubkey  written to %s\n", pubkeyFilename)
	} else {
		fmt.Printf("pubkey  %x\n", pubkey)
	}

	return nil
}

// readKeyFromFile reads a key from a named file.
func readKeyFromFile(filename string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return noise.ReadKey(f)
}

// handleStream bidirectionally connects a client stream with a TCP socket
// addressed by upstream.
func handleStream(stream *smux.Stream, upstream string, routes map[string]string, conv uint32) error {
	var first []byte
	if len(routes) > 0 {
		stream.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		stream.SetReadDeadline(time.Time{})
		first = buf[:n]
		upstream = peekRoute(first, routes, upstream)
	}
	br := io.MultiReader(bytes.NewReader(first), stream)
	dialer := net.Dialer{
		Timeout: upstreamDialTimeout,
	}
	upstreamConn, err := dialer.Dial("tcp", upstream)
	if err != nil {
		return fmt.Errorf("stream %08x:%d connect upstream: %v", conv, stream.ID(), err)
	}
	defer upstreamConn.Close()
	upstreamTCPConn := upstreamConn.(*net.TCPConn)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, upstreamTCPConn)
		if err == io.EOF {
			// smux Stream.Write may return io.EOF.
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy stream←upstream: %v", conv, stream.ID(), err)
		}
		upstreamTCPConn.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(upstreamTCPConn, br)
		if err == io.EOF {
			// smux Stream.WriteTo may return io.EOF.
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy upstream←stream: %v", conv, stream.ID(), err)
		}
		upstreamTCPConn.CloseWrite()
	}()
	wg.Wait()

	return nil
}

// acceptStreams wraps a KCP session in a Noise channel and an smux.Session,
// then awaits smux streams. It passes each stream to handleStream.
func acceptStreams(conn *kcp.UDPSession, privkey []byte, upstream string, routes map[string]string, acceptClientPayload bool) error {
	// Put a Noise channel on top of the KCP conn. HC and 1FTunnel
	// (0.7.26/XQ) clients send an extra payload in the first
	// handshake message; accept it instead of rejecting the session
	// as upstream dnstt does ("unexpected client payload").
	newServer := noise.NewServer
	if acceptClientPayload {
		newServer = noise.NewServerAcceptClientPayload
	}
	rw, err := newServer(conn, privkey)
	if err != nil {
		return err
	}

	// Put an smux session on top of the encrypted Noise channel.
	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveTimeout = idleTimeout
	smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024 // default is 65536
	sess, err := smux.Server(rw, smuxConfig)
	if err != nil {
		return err
	}
	defer sess.Close()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				log.Printf("AcceptStream temporary error: %v", err)
				continue
			}
			return err
		}
		log.Printf("begin stream %08x:%d", conn.GetConv(), stream.ID())
		go func() {
			defer func() {
				log.Printf("end stream %08x:%d", conn.GetConv(), stream.ID())
				stream.Close()
			}()
			err := handleStream(stream, upstream, routes, conn.GetConv())
			if err != nil {
				log.Printf("stream %08x:%d handleStream: %v", conn.GetConv(), stream.ID(), err)
			}
		}()
	}
}

// acceptSessions listens for incoming KCP connections and passes them to
// acceptStreams.
func acceptSessions(ln *kcp.Listener, privkey []byte, mtu int, upstream string, routes map[string]string, acceptClientPayload bool) error {
	for {
		conn, err := ln.AcceptKCP()
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				log.Printf("AcceptKCP temporary error: %v", err)
				continue
			}
			return err
		}
		log.Printf("begin session %08x", conn.GetConv())
		sessionStart := time.Now()
		// Permit coalescing the payloads of consecutive sends.
		conn.SetStreamMode(true)
		// Disable the dynamic congestion window (limit only by the
		// maximum of local and remote static windows).
		conn.SetNoDelay(
			0,  // default nodelay
			15, // interval 15 ms (28 Dec 2026 download experiment;
			// was 30, originally 10): flush() scans the whole
			// send buffer, and at flood-poll rates the 10 ms timer
			// plus per-ACK/per-Write flushes saturated a core on
			// 182 (27 Dec 2026). Window is halved since then and
			// write-delay is on, so 15 ms is the compromise: a
			// download batch is ready sooner for sendLoop's
			// bundle-fill wait instead of going out thin.
			0, // default resend
			1, // nc=1 => congestion window off
		)
		// Coalesce bulk writes until the next update tick instead
		// of flushing (full send-buffer scan) on every Write;
		// noise chunks writes at 4096 bytes, so a download paid
		// ~256 flush scans per MB.
		conn.SetWriteDelay(true)
		// Window 2048 (was 4096): parse_fastack/flush scan O(window)
		// per ACK/flush, so halving the window halves that CPU.
		// 2048x191B = ~390 KB in flight still covers SlowDNS
		// bandwidth-delay; receive window 1024 is plenty for the
		// small upstream direction.
		conn.SetWindowSize(2048, 1024)
		if rc := conn.SetMtu(mtu); !rc {
			panic(rc)
		}
		go func() {
			defer func() {
				log.Printf("end session %08x after %s", conn.GetConv(), time.Since(sessionStart).Round(time.Second))
				conn.Close()
			}()
			err := acceptStreams(conn, privkey, upstream, routes, acceptClientPayload)
			if err != nil && !errors.Is(err, io.ErrClosedPipe) {
				log.Printf("session %08x acceptStreams: %v", conn.GetConv(), err)
			}
		}()
	}
}

// nextPacketAt reads the next length-prefixed packet from
// payload starting at off, ignoring padding, and returns it as a
// sub-slice (no allocation; the caller copies what it keeps)
// plus the offset just past it. ok=false when no complete packet
// remains.
//
// The prefixing scheme is as follows. A length prefix L < 0xe0 means a data
// packet of L bytes. A length prefix L >= 0xe0 means padding of L - 0xe0 bytes
// (not counting the length of the length prefix itself).
func nextPacketAt(payload []byte, off int) (pkt []byte, next int, ok bool) {
	for off < len(payload) {
		prefix := payload[off]
		off++
		if prefix >= 224 {
			off += int(prefix - 224)
			if off > len(payload) {
				return nil, off, false
			}
			continue
		}
		end := off + int(prefix)
		if end > len(payload) {
			return nil, off, false
		}
		return payload[off:end], end, true
	}
	return nil, off, false
}

// trimNameSuffix is dns.Name.TrimSuffix without allocating a
// lowercase copy of every label on every query.
func trimNameSuffix(name, suffix dns.Name) (dns.Name, bool) {
	if len(name) < len(suffix) {
		return nil, false
	}
	split := len(name) - len(suffix)
	for i, label := range suffix {
		other := name[split+i]
		if len(other) != len(label) {
			return nil, false
		}
		for j, c := range label {
			o := other[j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if 'A' <= o && o <= 'Z' {
				o += 'a' - 'A'
			}
			if c != o {
				return nil, false
			}
		}
	}
	return name[:split], true
}

// responseFor constructs a response dns.Message that is appropriate for query.
// Along with the dns.Message, it returns the query's decoded data payload. If
// the returned dns.Message is nil, it means that there should be no response to
// this query. If the returned dns.Message has an Rcode() of dns.RcodeNoError,
// the message is a candidate for for carrying downstream data in a TXT record.
// responseFor also returns the requester's advertised UDP payload
// size (EDNS class, 512 when absent). Responses must never exceed
// it: a recursive resolver that did not advertise EDNS drops or
// truncates larger answers, which blackholes downstream data and
// makes the tunnel feel dead until the client reconnects
// (23 Dec 2026, noob: sessions stalled minutes after connect as
// the adaptive response size grew past 512).
func responseFor(query *dns.Message, domain dns.Name, mode string) (*dns.Message, []byte, int) {
	resp := &dns.Message{
		ID:       query.ID,
		Flags:    0x8000, // QR = 1, RCODE = no error
		Question: query.Question,
	}

	if query.Flags&0x8000 != 0 {
		// QR != 0, this is not a query. Don't even send a response.
		return nil, nil, 512
	}

	// Check for EDNS(0) support. Include our own OPT RR only if we receive
	// one from the requester.
	// https://tools.ietf.org/html/rfc6891#section-6.1.1
	// "Lack of presence of an OPT record in a request MUST be taken as an
	// indication that the requester does not implement any part of this
	// specification and that the responder MUST NOT include an OPT record
	// in its response."
	payloadSize := 0
	for _, rr := range query.Additional {
		if rr.Type != dns.RRTypeOPT {
			continue
		}
		if len(resp.Additional) != 0 {
			// https://tools.ietf.org/html/rfc6891#section-6.1.1
			// "If a query message with more than one OPT RR is
			// received, a FORMERR (RCODE=1) MUST be returned."
			resp.Flags |= dns.RcodeFormatError
			log.Printf("FORMERR: more than one OPT RR")
			return resp, nil, payloadSize
		}
		resp.Additional = append(resp.Additional, dns.RR{
			Name:  dns.Name{},
			Type:  dns.RRTypeOPT,
			Class: 4096, // responder's UDP payload size
			TTL:   0,
			Data:  []byte{},
		})
		additional := &resp.Additional[0]

		version := (rr.TTL >> 16) & 0xff
		if version != 0 {
			// https://tools.ietf.org/html/rfc6891#section-6.1.1
			// "If a responder does not implement the VERSION level
			// of the request, then it MUST respond with
			// RCODE=BADVERS."
			resp.Flags |= dns.ExtendedRcodeBadVers & 0xf
			additional.TTL = (dns.ExtendedRcodeBadVers >> 4) << 24
			log.Printf("BADVERS: EDNS version %d != 0", version)
			return resp, nil, payloadSize
		}

		payloadSize = int(rr.Class)
	}
	if payloadSize < 512 {
		// https://tools.ietf.org/html/rfc6891#section-6.1.1 "Values
		// lower than 512 MUST be treated as equal to 512."
		payloadSize = 512
	}
	// We will return RcodeFormatError if payloadSize is too small, but
	// first, check the name in order to set the AA bit properly.

	// There must be exactly one question.
	if len(query.Question) != 1 {
		resp.Flags |= dns.RcodeFormatError
		log.Printf("FORMERR: too few or too many questions (%d)", len(query.Question))
		return resp, nil, payloadSize
	}
	question := query.Question[0]
	// Check the name to see if it ends in our chosen domain, and extract
	// all that comes before the domain if it does. If it does not, we will
	// return RcodeNameError below, but prefer to return RcodeFormatError
	// for payload size if that applies as well.
	prefix, ok := trimNameSuffix(question.Name, domain)
	if !ok {
		// Not a name we are authoritative for.
		resp.Flags |= dns.RcodeNameError
		log.Printf("NXDOMAIN: not authoritative for %s", question.Name)
		return resp, nil, payloadSize
	}
	resp.Flags |= 0x0400 // AA = 1

	if query.Opcode() != 0 {
		// We don't support OPCODE != QUERY.
		resp.Flags |= dns.RcodeNotImplemented
		log.Printf("NOTIMPL: unrecognized OPCODE %d", query.Opcode())
		return resp, nil, payloadSize
	}

	if !modeQTypeAllowed(mode, question.Type) {
		resp.Flags |= dns.RcodeNameError
		// No log message here; it's common for recursive resolvers to
		// send NS or A queries when the client only asked for a TXT. I
		// suspect this is related to QNAME minimization, but I'm not
		// sure. https://tools.ietf.org/html/rfc7816
		// log.Printf("NXDOMAIN: QTYPE %d != TXT", question.Type)
		return resp, nil, payloadSize
	}

	// Join prefix labels uppercased in one allocation (was
	// bytes.Join + bytes.ToUpper: two allocations and copies).
	encLen := 0
	for _, label := range prefix {
		encLen += len(label)
	}
	encoded := make([]byte, 0, encLen)
	for _, label := range prefix {
		for _, c := range label {
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			encoded = append(encoded, c)
		}
	}
	payload := make([]byte, base32Encoding.DecodedLen(len(encoded)))
	n, err := base32Encoding.Decode(payload, encoded)
	if err != nil {
		// Base32 error, make like the name doesn't exist.
		resp.Flags |= dns.RcodeNameError
		log.Printf("NXDOMAIN: base32 decoding: %v", err)
		return resp, nil, payloadSize
	}
	payload = payload[:n]

	// ROODYZAIN: do not require EDNS. Real HC/1FTunnel clients often
	// query without EDNS (reference log: "edns 0 mtu 209"); sendLoop
	// caps each response at the advertised size (512 without EDNS)
	// and grows adaptively only within that cap.
	return resp, payload, payloadSize
}

// skipWireName returns the offset just past a possibly
// compressed DNS name at off, or -1 if malformed.
func skipWireName(buf []byte, off int) int {
	for {
		if off >= len(buf) {
			return -1
		}
		l := int(buf[off])
		switch {
		case l == 0:
			return off + 1
		case l >= 0xc0:
			if off+2 > len(buf) {
				return -1
			}
			return off + 2
		case l > 63:
			return -1
		default:
			off += 1 + l
			if off > len(buf) {
				return -1
			}
		}
	}
}

// skipWireRRs skips count resource records starting at off.
func skipWireRRs(buf []byte, off, count int) int {
	for i := 0; i < count; i++ {
		off = skipWireName(buf, off)
		if off < 0 || off+10 > len(buf) {
			return -1
		}
		rdlen := int(binary.BigEndian.Uint16(buf[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(buf) {
			return -1
		}
	}
	return off
}

// responseForWire is responseFor on raw wire bytes, without the
// full MessageFromWireFormat parse (~5 us, 106 allocs) that
// recvLoop paid per query on top of demux. It returns resp=nil
// for malformed packets and non-queries (drop, no response),
// matching recvLoop's old parse-error/QR behavior. The question
// name is copied once; labels slice into that copy, so the
// record stays valid after the read buffer is reused.
func responseForWire(buf []byte, domain dns.Name, mode string) (*dns.Message, []byte, int) {
	qw, ok := parseQuestionWire(buf)
	if !ok {
		return nil, nil, 512
	}
	flags := binary.BigEndian.Uint16(buf[2:4])
	if flags&0x8000 != 0 {
		return nil, nil, 512
	}
	anCount := int(binary.BigEndian.Uint16(buf[6:8]))
	nsCount := int(binary.BigEndian.Uint16(buf[8:10]))
	arCount := int(binary.BigEndian.Uint16(buf[10:12]))
	off := 12 + len(qw.name) + 4
	qtype := qw.qtype
	qclass := binary.BigEndian.Uint16(buf[off-2 : off])
	off = skipWireRRs(buf, off, anCount+nsCount)
	if off < 0 {
		return nil, nil, 512
	}
	// Scan Additional for OPT, validating section bounds and
	// trailing bytes like the full parser did.
	type optInfo struct {
		class uint16
		ttl   uint32
	}
	var opts []optInfo
	for i := 0; i < arCount; i++ {
		nameOff := off
		off = skipWireName(buf, off)
		if off < 0 || off+10 > len(buf) {
			return nil, nil, 512
		}
		rrType := binary.BigEndian.Uint16(buf[off : off+2])
		rrClass := binary.BigEndian.Uint16(buf[off+2 : off+4])
		rrTTL := binary.BigEndian.Uint32(buf[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(buf[off+8 : off+10]))
		off += 10
		if off+rdlen > len(buf) {
			return nil, nil, 512
		}
		if rrType == dns.RRTypeOPT {
			// OPT name must be root; a non-root OPT is just an
			// unknown RR to the old code path too (it only
			// checked Type), so keep that behavior.
			_ = nameOff
			opts = append(opts, optInfo{rrClass, rrTTL})
		}
		off += rdlen
	}
	if off != len(buf) {
		return nil, nil, 512
	}

	// Copy the question name once; labels slice into the copy.
	nameCopy := append([]byte(nil), qw.name...)
	var labels dns.Name
	for i := 0; i < qw.nLabel; i++ {
		start := qw.labels[i]
		l := int(nameCopy[start])
		labels = append(labels, nameCopy[start+1:start+1+l])
	}
	resp := &dns.Message{
		ID:    qw.id,
		Flags: 0x8000,
		Question: []dns.Question{
			{Name: labels, Type: qtype, Class: qclass},
		},
	}
	payloadSize := 0
	for _, opt := range opts {
		if len(resp.Additional) != 0 {
			resp.Flags |= dns.RcodeFormatError
			log.Printf("FORMERR: more than one OPT RR")
			return resp, nil, payloadSize
		}
		resp.Additional = append(resp.Additional, dns.RR{
			Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 4096, TTL: 0, Data: []byte{},
		})
		version := (opt.ttl >> 16) & 0xff
		if version != 0 {
			resp.Flags |= dns.ExtendedRcodeBadVers & 0xf
			resp.Additional[0].TTL = (dns.ExtendedRcodeBadVers >> 4) << 24
			log.Printf("BADVERS: EDNS version %d != 0", version)
			return resp, nil, payloadSize
		}
		payloadSize = int(opt.class)
	}
	if payloadSize < 512 {
		payloadSize = 512
	}
	prefix, ok := trimNameSuffix(labels, domain)
	if !ok {
		resp.Flags |= dns.RcodeNameError
		log.Printf("NXDOMAIN: not authoritative for %s", labels)
		return resp, nil, payloadSize
	}
	resp.Flags |= 0x0400 // AA = 1
	if opcode := (flags >> 11) & 0xf; opcode != 0 {
		resp.Flags |= dns.RcodeNotImplemented
		log.Printf("NOTIMPL: unrecognized OPCODE %d", opcode)
		return resp, nil, payloadSize
	}
	if !modeQTypeAllowed(mode, qtype) {
		resp.Flags |= dns.RcodeNameError
		return resp, nil, payloadSize
	}
	encLen := 0
	for _, label := range prefix {
		encLen += len(label)
	}
	encoded := make([]byte, 0, encLen)
	for _, label := range prefix {
		for _, c := range label {
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			encoded = append(encoded, c)
		}
	}
	payload := make([]byte, base32Encoding.DecodedLen(len(encoded)))
	n, err := base32Encoding.Decode(payload, encoded)
	if err != nil {
		resp.Flags |= dns.RcodeNameError
		log.Printf("NXDOMAIN: base32 decoding: %v", err)
		return resp, nil, payloadSize
	}
	return resp, payload[:n], payloadSize
}

// record represents a DNS message appropriate for a response to a previously
// received query, along with metadata necessary for sending the response.
// recvLoop sends instances of record to sendLoop via a channel. sendLoop
// receives instances of record and may fill in the message's Answer section
// before sending it.
type record struct {
	Resp     *dns.Message
	Addr     net.Addr
	ClientID turbotunnel.ClientID
	// PayloadSize is the requester's advertised UDP payload size
	// (EDNS class, 512 when absent); the response must fit in it.
	PayloadSize int
}

// growthStep is how far past the proven size a response may grow.
// allowed is always proven+growthStep (capped), so proven must
// never be inflated to allowed itself: the old decay set
// proven=allowed and regrowth added another 256 on any una
// advance, so a ping ACK undid every decay within seconds and
// the size oscillated back to 1232 forever (journal 233,
// 26 Dec 2026: session alive 0.5-2 min, ACK stops, decay to
// 512 does not recover, only a new session does).
// 384 (was 192, 28 Dec 2026 download experiment): HC download
// feels much faster than 1FTunnel; one reason is ramp speed.
// With 192 the size needed four proof rounds 512->704->896->
// 1088->1232, and every round is at least a resolver RTT with
// thin bundles. 384 reaches 1232 in two honest proofs
// (512 proven -> 896 allowed -> ~896 proven -> 1232) while
// decay/probation still pull a dropped size back down.
const growthStep = 384

// rzClientState tracks adaptive downstream response size per client.
// Reference servers start with ~209-byte KCP MTU / 512-byte DNS
// responses and grow only when client ACKs prove a larger response
// arrived ("mtu 929 (respons 1232 byte terbukti sampai)").
type rzClientState struct {
	allowed      int
	proven       int
	lastSent     int
	lastUna      uint32
	unaInit      bool
	lastProgress time.Time
	lastSeen     time.Time
	// proofs records data-bearing responses by the highest KCP
	// segment number they carried. A response size is only proven
	// when una advances past that segment; crediting the most
	// recent such response (not the largest) means a small
	// retransmit that unblocks una cannot falsely prove an
	// earlier large response that the resolver dropped. The old
	// rule (proven = lastSent on any una advance) let ping ACKs
	// re-prove 1232 after every decay, so allowed oscillated
	// 924<->1232 forever: ping jalan, internet mati (journal
	// 233/noob 25 Dec 2026).
	proofs []proofEntry
	// stalls counts consecutive ACK stalls; probation caps
	// regrowth for a while after a decay so one small ACK
	// cannot undo it.
	stalls         int
	lastDecay      time.Time
	probationCap   int
	probationUntil time.Time
	// pending holds bundled packets trimmed off a response that
	// overflowed the size cap; they go first into the next
	// response instead of being dropped for KCP to retransmit
	// after an RTO stall (25 Dec 2026: overflowed bundles were
	// answered empty, losing every segment in them).
	pending [][]byte
}

type rzClients struct {
	mu sync.Mutex
	m  map[turbotunnel.ClientID]*rzClientState
}

func newRzClients() *rzClients {
	return &rzClients{m: make(map[turbotunnel.ClientID]*rzClientState)}
}

// resetStaleLocked forgets adaptive state for a client unseen for
// over 90 s: a reconnecting app (or one returning from airplane
// mode) must start again at 512 like a fresh session instead of
// inheriting a proven 1232 from a dead path (26 Dec 2026: only
// airplane mode recovered a stuck session). Caller holds mu.
func resetStaleLocked(st *rzClientState, now time.Time) {
	if st.lastSeen.IsZero() || now.Sub(st.lastSeen) <= 90*time.Second {
		return
	}
	st.allowed = 512
	st.proven = 512 - growthStep
	st.lastSent = 0
	st.unaInit = false
	st.lastProgress = now
	st.proofs = nil
	st.stalls = 0
	st.lastDecay = time.Time{}
	st.probationCap = 0
	st.probationUntil = time.Time{}
	st.pending = nil
}

// allowedFor returns the client's adaptive response size,
// creating/resetting state and applying stall decay, all under
// one lock acquisition (sendLoop used to lock three times here:
// get, decay, read allowed).
func (c *rzClients) allowedFor(id turbotunnel.ClientID) (allowed, stalls int, decayed bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.m[id]
	if !ok {
		if len(c.m) > 4096 {
			for k, v := range c.m {
				if now.Sub(v.lastSeen) > 10*time.Minute {
					delete(c.m, k)
				}
			}
		}
		st = &rzClientState{allowed: 512, proven: 512 - growthStep, lastProgress: now}
		c.m[id] = st
	}
	resetStaleLocked(st, now)
	st.lastSeen = now
	decayed = decayOnStall(st, now)
	return st.allowed, st.stalls, decayed
}

type proofEntry struct {
	maxSn uint32
	size  int
}

// recordSent notes a data-bearing response of the given wire size
// carrying bundle packets, for later size proof via una.
func (c *rzClients) recordSent(id turbotunnel.ClientID, bundle [][]byte, size int) {
	var maxSn uint32
	found := false
	for _, p := range bundle {
		// KCP header: conv4 cmd1 frg1 wnd2 ts4 sn4 una4 len4.
		// Only PUSH (81) carries data segments.
		if len(p) < 24 || p[4] != 81 {
			continue
		}
		sn := binary.LittleEndian.Uint32(p[12:16])
		if !found || int32(sn-maxSn) > 0 {
			maxSn = sn
		}
		found = true
	}
	if !found {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.m[id]
	if !ok {
		return
	}
	st.lastSent = size
	st.proofs = append(st.proofs, proofEntry{maxSn, size})
	if len(st.proofs) > 256 {
		st.proofs = append(st.proofs[:0], st.proofs[len(st.proofs)-256:]...)
	}
}

// noteUna records KCP una from an upstream packet. Advancing una
// proves only the most recent recorded response whose segments it
// covers; see proofs above.
func (c *rzClients) noteUna(id turbotunnel.ClientID, p []byte) {
	if len(p) < 24 {
		return
	}
	una := binary.LittleEndian.Uint32(p[16:20])
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.m[id]
	if !ok {
		return
	}
	now := time.Now()
	resetStaleLocked(st, now)
	st.lastSeen = now
	if !st.unaInit {
		st.unaInit = true
		st.lastUna = una
		return
	}
	if int32(una-st.lastUna) > 0 {
		st.lastUna = una
		st.lastProgress = now
		credited := 0
		kept := st.proofs[:0]
		for _, e := range st.proofs {
			if int32(una-e.maxSn) > 0 {
				credited = e.size // latest covered response wins
			} else {
				kept = append(kept, e)
			}
		}
		st.proofs = kept
		if credited > st.proven {
			st.proven = credited
		} else if credited > 0 && st.stalls > 0 && credited < st.proven {
			// After a decay, a small retransmit unblocking una
			// is the honest proven size; keeping the old large
			// proven value let ping ACKs restore 1232 and the
			// stall repeated every minute (26 Dec 2026).
			st.proven = credited
		}
		if st.stalls > 0 && credited >= 896 && now.Sub(st.lastDecay) > 45*time.Second {
			st.stalls = 0 // sustained large delivery: stall history forgiven
		}
		allowed := st.proven + growthStep
		if allowed < 512 {
			allowed = 512
		}
		if allowed > maxUDPPayload {
			allowed = maxUDPPayload
		}
		if now.Before(st.probationUntil) && allowed > st.probationCap {
			allowed = st.probationCap
		}
		st.allowed = allowed
	}
}

// takePending removes and returns the client's trimmed-off packets.
func (c *rzClients) takePending(id turbotunnel.ClientID) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.m[id]
	if !ok || len(st.pending) == 0 {
		return nil
	}
	p := st.pending
	st.pending = nil
	return p
}

// addPending queues trimmed-off packets for the next response,
// ahead of anything already pending. Capped: excess is dropped
// and KCP retransmits it, rather than growing without bound for
// a client that stopped polling.
func (c *rzClients) addPending(id turbotunnel.ClientID, pkts [][]byte) {
	if len(pkts) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.m[id]
	if !ok {
		return
	}
	st.pending = append(pkts, st.pending...)
	if len(st.pending) > 64 {
		st.pending = st.pending[:64]
	}
}

// trimBundle drops packets from the end of a bundle until its
// wire length fits target, returning kept and dropped (in
// original order). At least one packet is always kept.
func trimBundle(packets [][]byte, target int, wireLen func([][]byte) int) (kept, dropped [][]byte) {
	kept = packets
	for len(kept) > 1 && wireLen(kept) > target {
		dropped = append([][]byte{kept[len(kept)-1]}, dropped...)
		kept = kept[:len(kept)-1]
	}
	return kept, dropped
}

// decayOnStall shrinks the adaptive response size when ACKs stop
// advancing: the path is not delivering responses this large.
// Decay is gentle (7/8, 3/4, 2/3) with 8 s probation at the
// decayed size: the harsh version (3/4, 2/3, 512 floor, 20 s
// probation, 25 Dec 2026 morning) cratered downloads, but the
// gentle version still oscillated because decay inflated
// proven to allowed, probation allowed +128, regrowth added
// +256 on any una advance, and stall history was forgiven by
// any progress 10 s after a decay — ping ACKs restored 1232
// and reset the escalation, so a stuck path never stayed at a
// working size (journal 233, 26 Dec 2026). Now proven is set
// growthStep below the decayed allowed, probation caps at the
// decayed size, and stalls are only forgiven by sustained
// large delivery. A truly stuck path still reaches ~512 in
// ~11 s (5+3+3). lastProgress is NOT reset here, so a
// continuing stall keeps decaying instead of waiting a fresh
// threshold each step.
// Caller must hold clients.mu. Reports whether it decayed.
func decayOnStall(st *rzClientState, now time.Time) bool {
	if st.allowed <= 512 {
		return false
	}
	threshold := 5 * time.Second
	if st.stalls > 0 {
		threshold = 3 * time.Second
	}
	if now.Sub(st.lastProgress) <= threshold {
		return false
	}
	if !st.lastDecay.IsZero() && now.Sub(st.lastDecay) < 3*time.Second {
		return false
	}
	switch st.stalls {
	case 0:
		st.allowed = st.allowed * 7 / 8
	case 1:
		st.allowed = st.allowed * 3 / 4
	default:
		st.allowed = st.allowed * 2 / 3
	}
	if st.allowed < 512 {
		st.allowed = 512
	}
	st.proven = st.allowed - growthStep
	if st.proven < 512-growthStep {
		st.proven = 512 - growthStep
	}
	st.lastSent = 0
	st.proofs = nil
	st.stalls++
	st.lastDecay = now
	st.probationCap = st.allowed
	st.probationUntil = now.Add(8 * time.Second)
	return true
}

// capAllowed never exceeds what the requester advertised (512
// without EDNS), whatever the adaptive state says.
func capAllowed(allowed, payloadSize int) int {
	if payloadSize >= 512 && allowed > payloadSize {
		return payloadSize
	}
	return allowed
}

var encodedCache sync.Map // int -> int

func maxEncodedFor(limit int) int {
	if v, ok := encodedCache.Load(limit); ok {
		return v.(int)
	}
	v := computeMaxEncodedPayload(limit)
	encodedCache.Store(limit, v)
	return v
}

var parseLog rateLimitedLogger

// recvLoop repeatedly calls dnsConn.ReadFrom, extracts the packets contained in
// the incoming DNS queries, and puts them on ttConn's incoming queue. Whenever
// a query calls for a response, constructs a partial response and passes it to
// sendLoop over ch.
func recvLoop(domain dns.Name, mode string, dnsConn net.PacketConn, ttConn *turbotunnel.QueuePacketConn, ch chan<- *record, clients *rzClients) error {
	for {
		var buf [4096]byte
		n, addr, err := dnsConn.ReadFrom(buf[:])
		if err != nil {
			return err
		}

		// Got a UDP packet. Parse header/question/OPT on the
		// wire; the full DNS parse per query was a major CPU/GC
		// cost under flood polling (27 Dec 2026).
		resp, payload, payloadSize := responseForWire(buf[:n], domain, mode)
		// Extract the ClientID from the payload.
		var clientID turbotunnel.ClientID
		n = copy(clientID[:], payload)
		payload = payload[n:]
		if n == len(clientID) {
			// Discard padding and pull out the packets contained in
			// the payload.
			off := 0
			for {
				var p []byte
				var ok bool
				p, off, ok = nextPacketAt(payload, off)
				if !ok {
					break
				}
				clients.noteUna(clientID, p)
				// Feed the incoming packet to KCP (QueueIncoming
				// copies, so the sub-slice is safe to pass).
				ttConn.QueueIncoming(p, clientID)
			}
		} else {
			// Payload is not long enough to contain a ClientID.
			if resp != nil && resp.Rcode() == dns.RcodeNoError {
				resp.Flags |= dns.RcodeNameError
				parseLog.Logf("NXDOMAIN: %d bytes are too short to contain a ClientID", n)
			}
		}
		// If a response is called for, pass it to sendLoop via the channel.
		if resp != nil {
			if payloadSize < 512 {
				payloadSize = 512
			}
			select {
			case ch <- &record{resp, addr, clientID, payloadSize}:
			default:
			}
		}
	}
}

// sendLoop repeatedly receives records from ch. Those that represent an error
// response, it sends on the network immediately. Those that represent a
// response capable of carrying data, it packs full of as many packets as will
// fit while keeping the total size under maxEncodedPayload, then sends it.
func sendLoop(dnsConn net.PacketConn, mode string, ttConn *turbotunnel.QueuePacketConn, ch <-chan *record, maxEncodedPayload int, clients *rzClients) error {
	var nextRec *record
	// One timer per sendLoop, reused: allocating a timer per
	// query at flood-poll rates feeds GC.
	timer := time.NewTimer(maxResponseDelay)
	if !timer.Stop() {
		<-timer.C
	}
	for {
		rec := nextRec
		nextRec = nil

		if rec == nil {
			var ok bool
			rec, ok = <-ch
			if !ok {
				break
			}
		}

		payloadLen := 0
		bundle := make([][]byte, 0, 8)
		allowed := 0
		if rec.Resp.Rcode() == dns.RcodeNoError && len(rec.Resp.Question) == 1 {
			// If it's a non-error response, we can fill the Answer
			// section with downstream packets.
			var stalls int
			var decayed bool
			allowed, stalls, decayed = clients.allowedFor(rec.ClientID)
			if decayed {
				log.Printf("client %x: no ACK progress (stall %d), response size decayed to %d", rec.ClientID[:4], stalls, allowed)
			}
			allowed = capAllowed(allowed, rec.PayloadSize)
			if rec.PayloadSize > 512 {
				statEdnsBig.Add(1)
			} else {
				statEdns512.Add(1)
			}
			statAllowed.Add(int64(allowed))
			statAllowedN.Add(1)
			limit := payloadLimitFor(rec.Resp.Question[0].Type, allowed, questionWireLen(rec.Resp.Question[0]))
			// Packets trimmed off an earlier overflowing bundle
			// go first, ahead of the outgoing queue.
			var leftover [][]byte
			for _, p := range clients.takePending(rec.ClientID) {
				if len(leftover) > 0 || (len(bundle) > 0 && limit-(2+len(p)) < 0) {
					leftover = append(leftover, p)
					continue
				}
				limit -= 2 + len(p)
				bundle = append(bundle, p)
			}
			clients.addPending(rec.ClientID, leftover)
			// Fetch queue channels once per record: Unstash and
			// OutgoingQueue each take the RemoteMap lock and
			// heap.Fix, and the old loop called both per packet.
			unstash := ttConn.Unstash(rec.ClientID)
			outgoing := ttConn.OutgoingQueue(rec.ClientID)
			if len(bundle) == 0 {
				// Wait for the first packet only, up to
				// maxResponseDelay or the next query.
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(maxResponseDelay)
				var p []byte
				select {
				case p = <-unstash:
				case p = <-outgoing:
				case <-timer.C:
				case nextRec = <-ch:
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if len(p) > 0 {
					limit -= 2 + len(p)
					bundle = append(bundle, p)
				}
			}
			// Drain further packets that are already queued.
			// The old loop re-armed a 0 timer and selected among
			// unstash/outgoing/timer/nextRec, so it could stop
			// bundling at random even with data ready; a plain
			// nonblocking drain is fuller and cheaper.
			//
			// Bundle-fill wait (28 Dec 2026 download experiment,
			// HC download feels faster): if the bundle still has
			// room for another segment and no next poll query is
			// queued, wait up to 8 ms for the next KCP batch
			// instead of sending a thin response. Bytes per poll
			// is the download ceiling when the resolver RTT
			// limits poll rate, so a fuller bundle is worth a
			// few ms; a queued next query cancels the wait, so
			// flood-polling clients never pay it.
			fillUntil := time.Now().Add(8 * time.Millisecond)
			for len(bundle) > 0 {
				var p []byte
				select {
				case p = <-unstash:
				default:
					select {
					case p = <-outgoing:
					default:
					}
				}
				if len(p) == 0 {
					if limit < 220 || nextRec != nil {
						break
					}
					wait := time.Until(fillUntil)
					if wait <= 0 {
						break
					}
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(wait)
					select {
					case p = <-unstash:
					case p = <-outgoing:
					case nextRec = <-ch:
					case <-timer.C:
					}
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					if len(p) == 0 {
						break
					}
				}
				if limit-(2+len(p)) < 0 {
					// Stash this packet to send in the next
					// response. With parallel sendLoops the
					// one-element stash may already be taken
					// by another loop; then queue it as
					// pending instead of losing the segment
					// to a KCP retransmit.
					if !ttConn.Stash(p, rec.ClientID) {
						clients.addPending(rec.ClientID, [][]byte{p})
					}
					break
				}
				limit -= 2 + len(p)
				bundle = append(bundle, p)
			}
		}

		// Never send a response larger than the requester
		// advertised, and never truncate one into corruption
		// (a cut TXT record is discarded whole by the client,
		// silently losing every bundled segment). A bundle that
		// overflows the adaptive size is trimmed packet by
		// packet from the end and the trimmed packets lead the
		// next response, instead of answering empty and losing
		// every segment in the bundle to an RTO retransmit.
		// Trimming uses the exact analytic wire length; the old
		// code rebuilt the whole encoded response per trimmed
		// packet (O(n^2) encode + allocs, 27 Dec 2026 CPU fix).
		capSize := maxUDPPayload
		if rec.PayloadSize >= 512 && rec.PayloadSize < capSize {
			capSize = rec.PayloadSize
		}
		var buf []byte
		if len(bundle) > 0 {
			target := allowed
			if target < 512 {
				target = 512
			}
			if target > capSize {
				target = capSize
			}
			framedLen := 0
			for _, p := range bundle {
				framedLen += 2 + len(p)
			}
			var dropped [][]byte
			for len(bundle) > 1 {
				wireLen, ok := responseWireLen(rec.Resp, mode, framedLen, true)
				if !ok {
					// Outside the fast-path shape: fall back
					// to measuring built responses.
					bundle, dropped = trimBundle(bundle, target, func(pkts [][]byte) int {
						n := 0
						for _, p := range pkts {
							n += 2 + len(p)
						}
						return len(buildResponseWire(rec.Resp, mode, frameBundle(pkts, n), true))
					})
					framedLen = 0
					for _, p := range bundle {
						framedLen += 2 + len(p)
					}
					break
				}
				if wireLen <= target {
					break
				}
				last := bundle[len(bundle)-1]
				dropped = append([][]byte{last}, dropped...)
				bundle = bundle[:len(bundle)-1]
				framedLen -= 2 + len(last)
			}
			clients.addPending(rec.ClientID, dropped)
			payloadLen = framedLen
			buf = buildResponseWire(rec.Resp, mode, frameBundle(bundle, framedLen), true)
		} else {
			buf = buildResponseWire(rec.Resp, mode, nil, false)
			if buf == nil {
				writeLog.Logf("resp WireFormat failed")
				continue
			}
		}
		dataBearing := payloadLen > 0
		if len(buf) > capSize && len(rec.Resp.Question) == 1 {
			// A single packet that cannot fit at all; answer
			// empty and let KCP retransmit it.
			log.Printf("response of %d bytes exceeds cap %d, answering empty", len(buf), capSize)
			buf = buildResponseWire(rec.Resp, mode, nil, true)
			if buf == nil {
				writeLog.Logf("resp WireFormat failed")
				continue
			}
			dataBearing = false
		}
		if len(buf) > maxUDPPayload {
			buf = buf[:maxUDPPayload]
			buf[2] |= 0x02 // TC = 1
			dataBearing = false
		}

		// Now we actually send the message as a UDP packet.
		_, err := dnsConn.WriteTo(buf, rec.Addr)
		if err == nil && dataBearing {
			// Only data-bearing responses can become size proof,
			// and only once una covers their segments.
			clients.recordSent(rec.ClientID, bundle, len(buf))
		}
		if err != nil {
			// net.ErrClosed means we'll never be able to send on
			// dnsConn, so terminate the loop. Treat all other
			// errors as temporary and simply log them.
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			writeLog.Logf("WriteTo error: %v", err)
			continue
		}
	}
	return nil
}

// frameBundle packs bundle packets with 2-byte length prefixes
// into one exact-size allocation.
func frameBundle(bundle [][]byte, framedLen int) []byte {
	payload := make([]byte, 0, framedLen)
	for _, p := range bundle {
		payload = append(payload, byte(len(p)>>8), byte(len(p)))
		payload = append(payload, p...)
	}
	return payload
}

var writeLog rateLimitedLogger

// computeMaxEncodedPayload computes the maximum amount of downstream TXT RR
// data that keep the overall response size less than maxUDPPayload, in the
// worst case when the response answers a query that has a maximum-length name
// in its Question section. Returns 0 in the case that no amount of data makes
// the overall response size small enough.
//
// This function needs to be kept in sync with sendLoop with regard to how it
// builds candidate responses.
func computeMaxEncodedPayload(limit int) int {
	// 64+64+64+62 octets, needs to be base32-decodable.
	maxLengthName, err := dns.NewName([][]byte{
		[]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		[]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		[]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		[]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
	})
	if err != nil {
		panic(err)
	}
	{
		// Compute the encoded length of maxLengthName and that its
		// length is actually at the maximum of 255 octets.
		n := 0
		for _, label := range maxLengthName {
			n += len(label) + 1
		}
		n += 1 // For the terminating null label.
		if n != 255 {
			panic(fmt.Sprintf("max-length name is %d octets, should be %d %s", n, 255, maxLengthName))
		}
	}

	queryLimit := uint16(limit)
	if int(queryLimit) != limit {
		queryLimit = 0xffff
	}
	query := &dns.Message{
		Question: []dns.Question{
			{
				Name:  maxLengthName,
				Type:  dns.RRTypeTXT,
				Class: dns.RRTypeTXT,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: queryLimit, // requester's UDP payload size
				TTL:   0,          // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	resp, _, _ := responseFor(query, dns.Name([][]byte{}), "1f")
	// As in sendLoop.
	resp.Answer = []dns.RR{
		{
			Name:  query.Question[0].Name,
			Type:  query.Question[0].Type,
			Class: query.Question[0].Class,
			TTL:   responseTTL,
			Data:  nil, // will be filled in below
		},
	}

	// Binary search to find the maximum payload length that does not result
	// in a wire-format message whose length exceeds the limit.
	low := 0
	high := 32768
	for low+1 < high {
		mid := (low + high) / 2
		resp.Answer[0].Data = dns.EncodeRDataTXT(make([]byte, mid))
		buf, err := resp.WireFormat()
		if err != nil {
			panic(err)
		}
		if len(buf) <= limit {
			low = mid
		} else {
			high = mid
		}
	}

	return low
}

func run(h *rzHandler, dnsConn net.PacketConn) error {
	defer dnsConn.Close()

	log.Printf("%s pubkey %x", h.name, noise.PubkeyFromPrivkey(h.privkey))

	// We have a variable amount of room in which to encode downstream
	// packets in each response, because each response must contain the
	// query's Question section, which is of variable length. But we cannot
	// give dynamic packet size limits to KCP; the best we can do is set a
	// global maximum which no packet will exceed. We choose that maximum to
	// keep the UDP payload size under maxUDPPayload, even in the worst case
	// of a maximum-length name in the query's Question section.
	maxEncodedPayload := computeMaxEncodedPayload(maxUDPPayload)
	// ROODYZAIN: KCP segment MTU stays small (reference starts at
	// 209-215); sendLoop bundles segments into responses that grow
	// adaptively from 512 to maxUDPPayload as ACKs prove delivery.
	mtu := 215
	if mtu < 80 {
		if mtu < 0 {
			mtu = 0
		}
		return fmt.Errorf("maximum UDP payload size of %d leaves only %d bytes for payload", maxUDPPayload, mtu)
	}
	log.Printf("effective MTU %d (respons adaptif 512 -> %d)", mtu, maxUDPPayload)

	// Start up the virtual PacketConn for turbotunnel.
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, idleTimeout*2)
	ln, err := kcp.ServeConn(nil, 0, 0, ttConn)
	if err != nil {
		return fmt.Errorf("opening KCP listener: %v", err)
	}
	defer ln.Close()

	// We will run acceptSessions, sendLoop, and recvLoop concurrently. The
	// first one to finish closes the done channel.
	doneChan := make(chan struct{})
	var doneOnce sync.Once
	done := func() { doneOnce.Do(func() { close(doneChan) }) }

	go func() {
		defer done()
		err := acceptSessions(ln, h.privkey, mtu, h.upstream, h.routes, true)
		if err != nil {
			log.Printf("acceptSessions: %v", err)
		}
	}()

	ch := make(chan *record, 512)
	clients := newRzClients()
	defer close(ch)

	// Four parallel sendLoops (27 Dec 2026, 182 lemot): with one
	// loop, a flood-polling client (~1250 qps on 182) evicted
	// every response with the next query before downstream data
	// could collect, so bundles went out empty or thin and the
	// resolver path saturated on query count instead of bytes.
	// Parallel loops each hold their query longer, filling
	// fuller bundles per response. Shared state is already
	// mutex-guarded (rzClients, rzConn.WriteTo, turbotunnel
	// queues); KCP tolerates the response reordering.
	for i := 0; i < 4; i++ {
		go func() {
			defer done()
			err := sendLoop(dnsConn, h.mode, ttConn, ch, maxEncodedPayload, clients)
			if err != nil {
				log.Printf("sendLoop: %v", err)
			}
		}()
	}

	go func() {
		defer done()
		err := recvLoop(h.domain, h.mode, dnsConn, ttConn, ch, clients)
		if err != nil {
			log.Printf("recvLoop: %v", err)
		}
	}()

	// Wait for any of acceptSessions, sendLoop, or recvLoop to return. In
	// normal operation, we don't expect any of these to return.
	<-doneChan

	return nil
}

func loadKey(filename, str string) []byte {
	if filename != "" && str != "" {
		fmt.Fprintln(os.Stderr, "only one of -privkey and -privkey-file may be used")
		os.Exit(1)
	}
	if filename != "" {
		k, err := readKeyFromFile(filename)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read privkey from file: %v\n", err)
			os.Exit(1)
		}
		return k
	}
	if str != "" {
		k, err := noise.DecodeKey(str)
		if err != nil {
			fmt.Fprintf(os.Stderr, "privkey format error: %v\n", err)
			os.Exit(1)
		}
		return k
	}
	log.Println("generating a temporary one-time keypair")
	k, err := noise.GeneratePrivkey()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return k
}

// stringList collects a repeatable flag value in order, so several
// -dnstt-domain/-dnstt-forward pairs can forward different DNSTT
// domains (one per Xray protocol: vless/vmess/trojan) to different
// loopback inbounds.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	// Soft memory limit: on a 1-2 GB VPS this process must never
	// again balloon past 1 GB RSS (23 Dec 2026). The runtime GCs
	// harder and returns heap to the OS near the limit. An
	// explicit GOMEMLIMIT in the environment wins.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(256 << 20)
	}
	// Allocation-heavy packet path: collect less often (heap
	// target 3x live instead of 2x) to cut GC CPU under query
	// floods; the memory limit above still bounds RSS. An
	// explicit GOGC in the environment wins.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(200)
	}
	var genKey bool
	var privkeyFilename, privkeyString, pubkeyFilename, udpAddr string
	var recordType string
	var hcDomain, hcPrivkeyFile, hcUpstream, hcForward string
	var xrayDomain, xrayPrivkeyFile, xrayRoute, xrayUpstream string
	var maxDomain, maxPrivkeyFile, maxUpstream string
	var dnsttDomains, dnsttForwards stringList

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `slowdns-roodyzain — SlowDNS HC + 1FTunnel + DNSTT dalam satu binary

Usage:
  %[1]s -gen-key -privkey-file PRIVKEYFILE -pubkey-file PUBKEYFILE
  %[1]s -udp ADDR -privkey-file PRIVKEYFILE DOMAIN UPSTREAMADDR
  %[1]s -udp :53 -hc-domain slow.example.com -hc-privkey-file hc.key -hc-upstream 127.0.0.1:2222 \
      -xray-domain x1ft.example.com -xray-privkey-file x1ft.key \
      -xray-route /vless=127.0.0.1:10090,/vmess=127.0.0.1:10091,/trojan=127.0.0.1:10092 \
      -dnstt-domain dnstt.example.com -dnstt-forward 127.0.0.1:5353 \
      ns1ft.example.com 127.0.0.1:2222

`, os.Args[0])
		flag.PrintDefaults()
	}
	flag.BoolVar(&genKey, "gen-key", false, "generate a server keypair; print to stdout or save to files")
	flag.IntVar(&maxUDPPayload, "mtu", maxUDPPayload, "maximum size of DNS responses")
	flag.StringVar(&privkeyString, "privkey", "", fmt.Sprintf("server private key (%d hex digits)", noise.KeyLen*2))
	flag.StringVar(&privkeyFilename, "privkey-file", "", "read server private key from file (with -gen-key, write to file)")
	flag.StringVar(&pubkeyFilename, "pubkey-file", "", "with -gen-key, write server public key to file")
	flag.StringVar(&udpAddr, "udp", "", "UDP address to listen on (required)")
	flag.StringVar(&recordType, "record-type", "auto", "HC DNS mode: auto, 1, 2, 4, 5, 6 (main domain: 1f)")
	flag.StringVar(&hcDomain, "hc-domain", "", "HTTP Custom SlowDNS domain (TXT/NULL/DNSKEY/SVCB/HTTPS)")
	flag.StringVar(&hcPrivkeyFile, "hc-privkey-file", "", "HC private key file")
	flag.StringVar(&hcUpstream, "hc-upstream", "", "HC TCP upstream (default: main upstream)")
	flag.StringVar(&hcForward, "hc-forward", "", "forward HC domain raw to this UDP target (official HC loopback, e.g. 127.0.0.1:5301); HC app rejects our own handshake reply (mutual Ed25519 identity), so HC must be served by the loopback binary")
	flag.StringVar(&xrayDomain, "xray-domain", "", "1FTunnel Xray domain")
	flag.StringVar(&xrayPrivkeyFile, "xray-privkey-file", "", "1FTunnel Xray private key file (default: main privkey)")
	flag.StringVar(&xrayRoute, "xray-route", "", "Xray WS routes PATH=HOST:PORT[,PATH=HOST:PORT...]")
	flag.StringVar(&xrayUpstream, "xray-upstream", "", "1FTunnel Xray fallback TCP upstream (default: main upstream)")
	flag.StringVar(&maxDomain, "max-domain", "", "MaxDNS domain (TXT/NULL/A/AAAA/NS/CNAME/MX/SRV/DNSKEY/SVCB/HTTPS/CAA)")
	flag.StringVar(&maxPrivkeyFile, "max-privkey-file", "", "MaxDNS private key file (default: main privkey)")
	flag.StringVar(&maxUpstream, "max-upstream", "", "MaxDNS TCP upstream (default: main upstream)")
	flag.Var(&dnsttDomains, "dnstt-domain", "DNSTT Xray (DeemXray) domain, forwarded raw (repeatable, paired with -dnstt-forward)")
	flag.Var(&dnsttForwards, "dnstt-forward", "DNSTT Xray UDP target, e.g. 127.0.0.1:5353 (repeatable, paired with -dnstt-domain)")
	flag.StringVar(&captureFile, "capture-file", "", "append raw DNS packets (hex) to file for diagnosis")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.Printf("slowdns-roodyzain (dnstt 1.20260501.0, CC0)")

	if genKey {
		if flag.NArg() != 0 || privkeyString != "" || udpAddr != "" {
			flag.Usage()
			os.Exit(1)
		}
		if err := generateKeypair(privkeyFilename, pubkeyFilename); err != nil {
			fmt.Fprintf(os.Stderr, "cannot generate keypair: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if flag.NArg() != 2 {
		flag.Usage()
		os.Exit(1)
	}
	if udpAddr == "" {
		fmt.Fprintln(os.Stderr, "the -udp option is required")
		os.Exit(1)
	}
	if pubkeyFilename != "" {
		fmt.Fprintln(os.Stderr, "-pubkey-file may only be used with -gen-key")
		os.Exit(1)
	}
	mainDomain, err := dns.ParseName(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid domain %+q: %v\n", flag.Arg(0), err)
		os.Exit(1)
	}
	upstream := flag.Arg(1)
	if _, _, err := net.SplitHostPort(upstream); err != nil {
		fmt.Fprintf(os.Stderr, "cannot parse upstream address %+q: %v\n", upstream, err)
		os.Exit(1)
	}
	routes, err := parseRoutes(xrayRoute)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mainKey := loadKey(privkeyFilename, privkeyString)
	// Main domain handler: 1FTunnel SSH domain by default. If no extra
	// handlers are configured and -record-type is an HC mode, the main
	// domain itself is the HC domain (drop-in slowdns replacement).
	mainMode := "1f"
	if hcDomain == "" && xrayDomain == "" && recordType != "auto" && recordType != "1f" {
		mainMode = recordType
	}
	handlers := []*rzHandler{
		{name: "main", domain: mainDomain, privkey: mainKey, upstream: upstream, mode: mainMode, queue: make(chan rzPacket, 2048)},
	}
	add := func(name, domainStr, keyFile, up, mode string, r map[string]string) {
		if domainStr == "" {
			return
		}
		d, err := dns.ParseName(domainStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid %s domain %+q: %v\n", name, domainStr, err)
			os.Exit(1)
		}
		key := mainKey
		if keyFile != "" {
			key = loadKey(keyFile, "")
		}
		if up == "" {
			up = upstream
		}
		handlers = append(handlers, &rzHandler{name: name, domain: d, privkey: key,
			upstream: up, routes: r, mode: mode, queue: make(chan rzPacket, 2048)})
	}
	if hcForward != "" && hcDomain != "" {
		d, err := dns.ParseName(hcDomain)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid hc domain %+q: %v\n", hcDomain, err)
			os.Exit(1)
		}
		handlers = append(handlers, &rzHandler{name: "hc", domain: d, forward: hcForward})
		log.Printf("hc forward %s -> %s", hcDomain, hcForward)
	} else {
		add("hc", hcDomain, hcPrivkeyFile, hcUpstream, "hc", nil)
	}
	add("xray", xrayDomain, xrayPrivkeyFile, xrayUpstream, "1f", routes)
	add("max", maxDomain, maxPrivkeyFile, maxUpstream, "max", routes)
	if len(dnsttDomains) != len(dnsttForwards) {
		fmt.Fprintln(os.Stderr, "-dnstt-domain dan -dnstt-forward harus berpasangan sama banyak")
		os.Exit(1)
	}
	for i, dnsttDomain := range dnsttDomains {
		d, err := dns.ParseName(dnsttDomain)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid dnstt domain %+q: %v\n", dnsttDomain, err)
			os.Exit(1)
		}
		// Stats name by loopback port: Surya (5302) and DNSTT
		// DeemXray (5353) share the -dnstt-forward flag but are
		// different apps in the stats log.
		fwdName := "dnstt"
		if strings.HasSuffix(dnsttForwards[i], ":5302") {
			fwdName = "surya"
		}
		handlers = append(handlers, &rzHandler{name: fwdName, domain: d, forward: dnsttForwards[i]})
		log.Printf("dnstt forward %s -> %s", dnsttDomain, dnsttForwards[i])
	}

	dnsConn, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "opening UDP listener: %v\n", err)
		os.Exit(1)
	}
	defer dnsConn.Close()
	// ROODYZAIN: default UDP receive buffer (256 KB) drops bursts of
	// resolver duplicate queries (13k RcvbufErrors seen live), making
	// DNSTT feel heavy. Match the 233 dnstt socket: 4 MB as reported
	// by ss (rb4194304). Linux doubles SO_RCVBUF/SO_SNDBUF, so set
	// 2 MB here to land on a 4 MB kernel buffer (setting 4 MB would
	// report 8 MB). rmem_max/wmem_max must be at least 2 MB; the
	// tuneslowdns tuning sets max 4 MB/default 256 KB.
	if uc, ok := dnsConn.(*net.UDPConn); ok {
		if err := uc.SetReadBuffer(2 << 20); err != nil {
			log.Printf("SetReadBuffer: %v", err)
		}
		if err := uc.SetWriteBuffer(2 << 20); err != nil {
			log.Printf("SetWriteBuffer: %v", err)
		}
	}
	var mu sync.Mutex
	for _, h := range handlers {
		if h.forward != "" {
			continue
		}
		log.Printf("handler %s domain %s mode %s upstream %s", h.name, h.domain, h.mode, h.upstream)
		go func(h *rzHandler) {
			if err := run(h, &rzConn{h: h, real: dnsConn, mu: &mu}); err != nil {
				log.Printf("%s: %v", h.name, err)
			}
		}(h)
	}
	if err := demuxLoop(dnsConn, handlers, &mu); err != nil {
		log.Fatal(err)
	}
}
