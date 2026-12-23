// Package noise provides a net.Conn-like interface for a
// Noise_NK_25519_ChaChaPoly_BLAKE2s. It encodes Noise messages onto a reliable
// stream using 16-bit length prefixes.
//
// https://noiseprotocol.org/noise.html
package noise

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

// The length of public and private keys as returned by GeneratePrivkey.
const KeyLen = 32

// cipherSuite represents 25519_ChaChaPoly_BLAKE2s.
var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// readMessage reads a length-prefixed message from r. It returns a nil error
// only when a complete message was read. It returns io.EOF only when there were
// 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when EOF
// occurs in the middle of an encoded message.
func readMessage(r io.Reader) ([]byte, error) {
	var length uint16
	err := binary.Read(r, binary.BigEndian, &length)
	if err != nil {
		// We may return a real io.EOF only here.
		return nil, err
	}
	msg := make([]byte, int(length))
	_, err = io.ReadFull(r, msg)
	// Here we must change io.EOF to io.ErrUnexpectedEOF.
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return msg, err
}

// writeMessage writes msg as a length-prefixed message to w. It panics if the
// length of msg cannot be represented in 16 bits.
func writeMessage(w io.Writer, msg []byte) error {
	length := uint16(len(msg))
	if int(length) != len(msg) {
		panic(len(msg))
	}
	err := binary.Write(w, binary.BigEndian, length)
	if err != nil {
		return err
	}
	_, err = w.Write(msg)
	return err
}

// socket is the internal type that represents a Noise-wrapped
// io.ReadWriteCloser.
type socket struct {
	recvPipe   *io.PipeReader
	sendCipher *noise.CipherState
	io.ReadWriteCloser
}

func newSocket(rwc io.ReadWriteCloser, recvCipher, sendCipher *noise.CipherState) *socket {
	pr, pw := io.Pipe()
	// This loop calls readMessage, decrypts the messages, and feeds them
	// into recvPipe where they will be returned from Read.
	go func() (err error) {
		defer func() {
			pw.CloseWithError(err)
		}()
		for {
			msg, err := readMessage(rwc)
			if err != nil {
				return err
			}
			p, err := recvCipher.Decrypt(nil, nil, msg)
			if err != nil {
				return err
			}
			_, err = pw.Write(p)
			if err != nil {
				return err
			}
		}
	}()
	return &socket{
		sendCipher:      sendCipher,
		recvPipe:        pr,
		ReadWriteCloser: rwc,
	}
}

// Read reads decrypted data from the wrapped io.Reader.
func (s *socket) Read(p []byte) (int, error) {
	return s.recvPipe.Read(p)
}

// Write writes encrypted data from the wrapped io.Writer.
func (s *socket) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 4096 {
			n = 4096
		}
		msg, err := s.sendCipher.Encrypt(nil, nil, p[:n])
		if err != nil {
			return total, err
		}
		err = writeMessage(s.ReadWriteCloser, msg)
		if err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// newConfig instantiates configuration settings that are common to clients and
// servers.
func newConfig() noise.Config {
	return noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte("dnstt 2020-04-13"),
	}
}

// NewClient wraps an io.ReadWriteCloser in a Noise protocol as a client, and
// returns after completing the handshake. It returns a non-nil error if there
// is an error during the handshake.
func NewClient(rwc io.ReadWriteCloser, serverPubkey []byte) (io.ReadWriteCloser, error) {
	config := newConfig()
	config.Initiator = true
	config.PeerStatic = serverPubkey
	handshakeState, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, err
	}

	// -> e, es
	msg, _, _, err := handshakeState.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	err = writeMessage(rwc, msg)
	if err != nil {
		return nil, err
	}

	// <- e, es
	msg, err = readMessage(rwc)
	if err != nil {
		return nil, err
	}
	payload, sendCipher, recvCipher, err := handshakeState.ReadMessage(nil, msg)
	if err != nil {
		return nil, err
	}
	if len(payload) != 0 {
		return nil, errors.New("unexpected server payload")
	}

	return newSocket(rwc, recvCipher, sendCipher), nil
}

// appClientPubkey is the static public key the 1FTunnel client
// presents in its Noise_KK handshake ("app lock" in the reference
// server). It is a public key, embedded so the app can connect;
// standard dnstt clients use Noise_NK instead and are accepted
// unless SLOWDNS_APP_LOCK=1 restricts the server to the app.
const appClientPubkeyHex = "848322c49d9bf2205c4a301889fba6ac5478956237a1c7a512fb906a8d834b0a"

// appClientPubkeyV2Hex is the static public key the 1FTunnel
// 0.7.26 client presents in its Noise_KK handshake ("kunci v2" /
// XQ engine). Verified offline against a captured 0.7.26 first
// handshake message (48 bytes, empty payload): KK with this key,
// ChaChaPoly_BLAKE2s, prologue "dnstt 2020-04-13" authenticates;
// KK v1 and NK do not. The v1 key above is kept so older app
// versions still connect.
const appClientPubkeyV2Hex = "d9aaae6f9c3e877e0ed3e7960ec212d625aa778cc20db07d1a89b9357edbc324"

// NewServer wraps an io.ReadWriteCloser in a Noise protocol as a server, and
// returns after completing the handshake. It returns a non-nil error if there
// is an error during the handshake.
func NewServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (io.ReadWriteCloser, error) {
	return newServer(rwc, serverPrivkey, false)
}

// NewServerAcceptClientPayload is like NewServer but accepts a
// non-empty payload in the client's first handshake message instead
// of rejecting it. The HTTP Custom app sends an extra authentication
// payload there; upstream dnstt (and NewServer) reject it, which
// made HC sessions die in the handshake ("unexpected client
// payload"). Only the payload length is logged, never its contents.
// Experiment 18 Dec 2026: if the app then continues to streams, HC
// works; if it drops after our reply, it wants an official server
// identity in the server payload.
func NewServerAcceptClientPayload(rwc io.ReadWriteCloser, serverPrivkey []byte) (io.ReadWriteCloser, error) {
	return newServer(rwc, serverPrivkey, true)
}

// newServer implements NewServer. The first handshake message is
// read once and tried against each accepted mode in order:
// Noise_KK with the 1FTunnel 0.7.26 app key (kunci v2), KK with
// the older app key, Noise_NK for standard dnstt clients (unless
// SLOWDNS_APP_LOCK restricts the server to the app), and IK/XK
// (client static transmitted in the handshake). All modes use
// ChaChaPoly_BLAKE2s and the dnstt prologue. No plaintext-first-
// message patterns: they cannot authenticate the first message,
// and replying to one desynchronizes the stream and hangs the
// session until timeout. Only the first message length, the
// winning mode, payload lengths, and a hash of the peer static
// key are logged, never payload contents.
func newServer(rwc io.ReadWriteCloser, serverPrivkey []byte, acceptClientPayload bool) (io.ReadWriteCloser, error) {
	if d, ok := rwc.(interface{ SetReadDeadline(time.Time) error }); ok {
		d.SetReadDeadline(time.Now().Add(60 * time.Second))
		defer d.SetReadDeadline(time.Time{})
	}
	// -> e, es (NK) or e, es, ss (KK) or e, es, s, ss (IK) ...
	msg, err := readMessage(rwc)
	if err != nil {
		return nil, err
	}
	log.Printf("noise: first handshake message %d bytes", len(msg))
	if os.Getenv("SLOWDNS_DEBUG_HANDSHAKE") == "1" {
		// Ephemeral public key + sealed payload; not secret. Lets
		// us test further modes offline against this capture.
		log.Printf("noise: first handshake message hex %x", msg)
	}

	appPubkey, err := hex.DecodeString(appClientPubkeyHex)
	if err != nil {
		return nil, err
	}
	appPubkeyV2, err := hex.DecodeString(appClientPubkeyV2Hex)
	if err != nil {
		return nil, err
	}
	strict := false
	switch strings.ToLower(os.Getenv("SLOWDNS_APP_LOCK")) {
	case "1", "on", "yes", "true":
		strict = true
	}

	type mode struct {
		name       string
		pattern    noise.HandshakePattern
		peerStatic []byte
	}
	modes := []mode{
		{"kk-v2", noise.HandshakeKK, appPubkeyV2},
		{"kk-v1", noise.HandshakeKK, appPubkey},
	}
	if !strict {
		modes = append(modes, mode{"nk", noise.HandshakeNK, nil})
	}
	modes = append(modes,
		mode{"ik", noise.HandshakeIK, nil},
		mode{"xk", noise.HandshakeXK, nil},
	)

	var lastErr error
	for _, m := range modes {
		config := noise.Config{
			CipherSuite: cipherSuite,
			Pattern:     m.pattern,
			Prologue:    []byte("dnstt 2020-04-13"),
			Initiator:   false,
			StaticKeypair: noise.DHKey{
				Private: serverPrivkey,
				Public:  PubkeyFromPrivkey(serverPrivkey),
			},
			PeerStatic: m.peerStatic,
		}
		hs, err := noise.NewHandshakeState(config)
		if err != nil {
			lastErr = err
			continue
		}
		payload, recvCipher, sendCipher, err := hs.ReadMessage(nil, msg)
		if err != nil {
			lastErr = err
			continue
		}
		if len(payload) != 0 && !acceptClientPayload {
			return nil, errors.New("unexpected client payload")
		}
		// First message authenticated (or plaintext pattern). Drive
		// the rest of the handshake: write our message, and for
		// three-message patterns read the client's last message.
		for recvCipher == nil {
			var out []byte
			out, recvCipher, sendCipher, err = hs.WriteMessage(nil, nil)
			if err != nil {
				break
			}
			if err = writeMessage(rwc, out); err != nil {
				break
			}
			if recvCipher != nil {
				break
			}
			var in []byte
			in, err = readMessage(rwc)
			if err != nil {
				break
			}
			var p []byte
			p, recvCipher, sendCipher, err = hs.ReadMessage(nil, in)
			if err == nil && len(p) != 0 && !acceptClientPayload {
				err = errors.New("unexpected client payload")
			}
		}
		if err != nil {
			// We may already have written a reply; the stream is
			// desynchronized for any other mode, so stop here.
			log.Printf("noise: mode=%s first message ok, handshake then failed: %v", m.name, err)
			return nil, err
		}
		peer := hs.PeerStatic()
		peerHash := ""
		if len(peer) != 0 {
			sum := sha256.Sum256(peer)
			peerHash = hex.EncodeToString(sum[:8])
		}
		log.Printf("noise: handshake ok mode=%s client payload %d bytes peer-static-sha256 %s", m.name, len(payload), peerHash)
		return newSocket(rwc, recvCipher, sendCipher), nil
	}
	return nil, lastErr
}

// GeneratePrivkey generates a private key. The corresponding public key can be
// derived using PubkeyFromPrivkey.
func GeneratePrivkey() ([]byte, error) {
	pair, err := noise.DH25519.GenerateKeypair(rand.Reader)
	return pair.Private, err
}

// PubkeyFromPrivkey returns the public key that corresponds to privkey.
func PubkeyFromPrivkey(privkey []byte) []byte {
	pubkey, err := curve25519.X25519(privkey, curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	return pubkey
}

// ReadKey reads a hex-encoded key from r. r must consist of a single line, with
// or without a '\n' line terminator. The line must consist of KeyLen
// hex-encoded bytes.
func ReadKey(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(io.LimitReader(r, 100))
	line, err := br.ReadString('\n')
	if err == io.EOF {
		err = nil
	}
	if err == nil {
		// Check that we're at EOF.
		_, err = br.ReadByte()
		if err == io.EOF {
			err = nil
		} else if err == nil {
			err = fmt.Errorf("file contains more than one line")
		}
	}
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(line, "\n")
	return DecodeKey(line)
}

// WriteKey writes the hex-encoded key in a single line to w.
func WriteKey(w io.Writer, key []byte) error {
	_, err := fmt.Fprintf(w, "%x\n", key)
	return err
}

// DecodeKey decodes a hex-encoded private or public key.
func DecodeKey(s string) ([]byte, error) {
	key, err := hex.DecodeString(s)
	if err == nil && len(key) != KeyLen {
		err = fmt.Errorf("length is %d, expected %d", len(key), KeyLen)
	}
	return key, err
}

// EncodeKey encodes a hex-encoded private or public key.
func EncodeKey(key []byte) string {
	return hex.EncodeToString(key)
}
