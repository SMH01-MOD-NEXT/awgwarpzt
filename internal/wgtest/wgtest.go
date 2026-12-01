// Package wgtest checks WARP endpoints end to end without root or a TUN
// device: it performs a real WireGuard (Noise IKpsk2) handshake over UDP,
// then sends ICMP echo requests inside the encrypted tunnel and waits for the
// replies. AmneziaWG masking packets and junk can be sent before every
// handshake initiation, exactly like the generated configs do.
package wgtest

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1    = "mac1----"

	msgInitiation = 1
	msgResponse   = 2
	msgData       = 4
	initiationLen = 148
	responseLen   = 92
)

var (
	errNotResponse = errors.New("not a handshake response for this session")
	errNotData     = errors.New("not a data packet for this session")
)

// Keys holds the local static key pair and the peer's public key.
type Keys struct {
	private, public, peer [32]byte
}

// ParseKeys decodes base64 WireGuard keys as stored in a WARP profile.
func ParseKeys(privateKey, peerPublicKey string) (Keys, error) {
	var k Keys
	if err := decodeKey(privateKey, &k.private); err != nil {
		return k, fmt.Errorf("private key: %w", err)
	}
	if err := decodeKey(peerPublicKey, &k.peer); err != nil {
		return k, fmt.Errorf("peer public key: %w", err)
	}
	pub, err := curve25519.X25519(k.private[:], curve25519.Basepoint)
	if err != nil {
		return k, err
	}
	copy(k.public[:], pub)
	return k, nil
}

func decodeKey(s string, dst *[32]byte) error {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	if len(b) != 32 {
		return errors.New("key must be 32 bytes")
	}
	copy(dst[:], b)
	return nil
}

func newBlake() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

func hashOf(parts ...[]byte) [32]byte {
	h := newBlake()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hmacOf(key []byte, parts ...[]byte) [32]byte {
	m := hmac.New(newBlake, key)
	for _, p := range parts {
		m.Write(p)
	}
	var out [32]byte
	m.Sum(out[:0])
	return out
}

// kdf is the WireGuard HKDF construction over HMAC-BLAKE2s.
func kdf(c [32]byte, input []byte, n int) [][32]byte {
	t0 := hmacOf(c[:], input)
	out := make([][32]byte, n)
	var prev []byte
	for i := 0; i < n; i++ {
		out[i] = hmacOf(t0[:], prev, []byte{byte(i + 1)})
		prev = out[i][:]
	}
	return out
}

func nonce(counter uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(n[4:], counter)
	return n
}

func aeadSeal(key [32]byte, counter uint64, dst, plaintext, ad []byte) []byte {
	a, _ := chacha20poly1305.New(key[:])
	return a.Seal(dst, nonce(counter), plaintext, ad)
}

func aeadOpen(key [32]byte, counter uint64, ciphertext, ad []byte) ([]byte, error) {
	a, _ := chacha20poly1305.New(key[:])
	return a.Open(nil, nonce(counter), ciphertext, ad)
}

func tai64n(t time.Time) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, uint64(1<<62+10+t.Unix()))
	binary.BigEndian.PutUint32(b[8:], uint32(t.Nanosecond()))
	return b
}

type handshake struct {
	c, h     [32]byte
	ephemera [32]byte
	localIdx uint32
}

// initiation builds a handshake initiation message (type 1, reserved bytes
// zero as Zero Trust requires).
func (k Keys) initiation(now time.Time) (*handshake, []byte, error) {
	hs := &handshake{}
	if _, err := rand.Read(hs.ephemera[:]); err != nil {
		return nil, nil, err
	}
	var idx [4]byte
	if _, err := rand.Read(idx[:]); err != nil {
		return nil, nil, err
	}
	hs.localIdx = binary.LittleEndian.Uint32(idx[:])
	ePub, err := curve25519.X25519(hs.ephemera[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	c := hashOf([]byte(construction))
	h := hashOf(c[:], []byte(identifier))
	h = hashOf(h[:], k.peer[:])
	c = kdf(c, ePub, 1)[0]
	h = hashOf(h[:], ePub)
	ss, err := curve25519.X25519(hs.ephemera[:], k.peer[:])
	if err != nil {
		return nil, nil, err
	}
	r := kdf(c, ss, 2)
	c = r[0]
	static := aeadSeal(r[1], 0, nil, k.public[:], h[:])
	h = hashOf(h[:], static)
	if ss, err = curve25519.X25519(k.private[:], k.peer[:]); err != nil {
		return nil, nil, err
	}
	r = kdf(c, ss, 2)
	c = r[0]
	ts := aeadSeal(r[1], 0, nil, tai64n(now), h[:])
	h = hashOf(h[:], ts)

	msg := make([]byte, 0, initiationLen)
	msg = append(msg, msgInitiation, 0, 0, 0)
	msg = binary.LittleEndian.AppendUint32(msg, hs.localIdx)
	msg = append(msg, ePub...)
	msg = append(msg, static...)
	msg = append(msg, ts...)
	macKey := hashOf([]byte(labelMAC1), k.peer[:])
	m, err := blake2s.New128(macKey[:])
	if err != nil {
		return nil, nil, err
	}
	m.Write(msg)
	msg = m.Sum(msg)
	msg = append(msg, make([]byte, 16)...) // mac2: no cookie
	hs.c, hs.h = c, h
	return hs, msg, nil
}

type session struct {
	send, recv          [32]byte
	localIdx, remoteIdx uint32
	counter             uint64
}

// consumeResponse authenticates a handshake response and derives the
// transport keys.
func (k Keys) consumeResponse(hs *handshake, pkt []byte) (*session, error) {
	if len(pkt) != responseLen || pkt[0] != msgResponse || binary.LittleEndian.Uint32(pkt[8:12]) != hs.localIdx {
		return nil, errNotResponse
	}
	eR, empty := pkt[12:44], pkt[44:60]
	c, h := hs.c, hs.h
	c = kdf(c, eR, 1)[0]
	h = hashOf(h[:], eR)
	ss, err := curve25519.X25519(hs.ephemera[:], eR)
	if err != nil {
		return nil, err
	}
	c = kdf(c, ss, 1)[0]
	if ss, err = curve25519.X25519(k.private[:], eR); err != nil {
		return nil, err
	}
	c = kdf(c, ss, 1)[0]
	var psk [32]byte
	r := kdf(c, psk[:], 3)
	c = r[0]
	h = hashOf(h[:], r[1][:])
	if _, err := aeadOpen(r[2], 0, empty, h[:]); err != nil {
		return nil, errNotResponse
	}
	t := kdf(c, nil, 2)
	return &session{
		send: t[0], recv: t[1],
		localIdx: hs.localIdx, remoteIdx: binary.LittleEndian.Uint32(pkt[4:8]),
	}, nil
}

// seal wraps an IP packet into a transport data message.
func (s *session) seal(payload []byte) []byte {
	padded := payload
	if r := len(payload) % 16; r != 0 {
		padded = append(append([]byte{}, payload...), make([]byte, 16-r)...)
	}
	pkt := make([]byte, 16, 16+len(padded)+chacha20poly1305.Overhead)
	pkt[0] = msgData
	binary.LittleEndian.PutUint32(pkt[4:], s.remoteIdx)
	binary.LittleEndian.PutUint64(pkt[8:], s.counter)
	pkt = aeadSeal(s.send, s.counter, pkt, padded, nil)
	s.counter++
	return pkt
}

// open decrypts a transport data message addressed to this session.
func (s *session) open(pkt []byte) ([]byte, error) {
	if len(pkt) < 32 || pkt[0] != msgData || binary.LittleEndian.Uint32(pkt[4:8]) != s.localIdx {
		return nil, errNotData
	}
	return aeadOpen(s.recv, binary.LittleEndian.Uint64(pkt[8:16]), pkt[16:], nil)
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

const echoPayload = "awgwarpzt endpoint test payload!"

// echoRequest builds an IPv4 ICMP echo request from src to dst.
func echoRequest(src, dst netip.Addr, id, seq uint16) []byte {
	icmp := make([]byte, 8+len(echoPayload))
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], echoPayload)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	ip := make([]byte, 20, 20+len(icmp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(icmp)))
	binary.BigEndian.PutUint16(ip[4:], seq)
	ip[8] = 64 // TTL
	ip[9] = 1  // ICMP
	s4, d4 := src.As4(), dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	return append(ip, icmp...)
}

// parseEchoReply returns the sequence number of an ICMP echo reply from `from`
// with the given identifier.
func parseEchoReply(p []byte, from netip.Addr, id uint16) (uint16, bool) {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 {
		return 0, false
	}
	ihl := int(p[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(p[2:4]))
	if ihl < 20 || total > len(p) || total < ihl+8 {
		return 0, false
	}
	if netip.AddrFrom4([4]byte(p[12:16])) != from {
		return 0, false
	}
	icmp := p[ihl:total]
	if icmp[0] != 0 || binary.BigEndian.Uint16(icmp[4:]) != id {
		return 0, false
	}
	return binary.BigEndian.Uint16(icmp[6:]), true
}

// Junk describes the AmneziaWG junk packets (Jc, Jmin, Jmax).
type Junk struct{ Count, Min, Max int }

// Options controls a probe.
type Options struct {
	Source  netip.Addr    // tunnel IPv4 address of the device
	Target  netip.Addr    // IPv4 address pinged through the tunnel
	Count   int           // echo requests per endpoint
	Timeout time.Duration // wait for each handshake response / echo reply
	Tries   int           // handshake attempts
	Mask    [][]byte      // AmneziaWG I-packets sent before every initiation
	Junk    Junk
}

// Status is the outcome of a probe.
type Status int

// Probe outcomes, ordered from worst to best.
const (
	StatusSkipped     Status = iota // not tested (interrupted)
	StatusError                     // local error (resolve, socket, ...)
	StatusNoHandshake               // no valid handshake response
	StatusNoPing                    // handshake OK but no echo reply
	StatusOK                        // echo replies received through the tunnel
)

// Result is the outcome of probing one endpoint.
type Result struct {
	Endpoint       string
	Status         Status
	Handshake      time.Duration
	Sent, Received int
	MinRTT, AvgRTT time.Duration
	Err            error
}

// Loss returns the ping loss in percent.
func (r Result) Loss() float64 {
	if r.Sent == 0 {
		return 100
	}
	return 100 * float64(r.Sent-r.Received) / float64(r.Sent)
}

// Better reports whether r is a better outcome than o.
func (r Result) Better(o Result) bool {
	if r.Status != o.Status {
		return r.Status > o.Status
	}
	return r.Received > o.Received
}

func randUint(n int) int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.LittleEndian.Uint32(b[:]) % uint32(n))
}

func (o Options) sendPrelude(c *net.UDPConn) error {
	for _, p := range o.Mask {
		if _, err := c.Write(p); err != nil {
			return err
		}
	}
	for i := 0; i < o.Junk.Count; i++ {
		n := o.Junk.Min
		if o.Junk.Max > o.Junk.Min {
			n += randUint(o.Junk.Max - o.Junk.Min + 1)
		}
		b := make([]byte, n)
		_, _ = rand.Read(b)
		if _, err := c.Write(b); err != nil {
			return err
		}
	}
	return nil
}

// Probe handshakes with endpoint (host:port) and pings o.Target through the
// tunnel.
func Probe(ctx context.Context, k Keys, endpoint string, o Options) Result {
	res := Result{Endpoint: endpoint, Status: StatusError}
	raddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		res.Err = err
		return res
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		res.Err = err
		return res
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	buf := make([]byte, 2048)
	var s *session
	for try := 0; try < max(1, o.Tries) && s == nil && ctx.Err() == nil; try++ {
		hs, pkt, err := k.initiation(time.Now())
		if err != nil {
			res.Err = err
			return res
		}
		if err := o.sendPrelude(conn); err != nil {
			res.Err = err
			return res
		}
		start := time.Now()
		if _, err := conn.Write(pkt); err != nil {
			res.Err = err
			return res
		}
		_ = conn.SetReadDeadline(start.Add(o.Timeout))
		for s == nil {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if sess, err := k.consumeResponse(hs, buf[:n]); err == nil {
				s, res.Handshake = sess, time.Since(start)
			}
		}
	}
	if ctx.Err() != nil && s == nil {
		res.Status = StatusSkipped
		return res
	}
	if s == nil {
		res.Status = StatusNoHandshake
		return res
	}
	res.Status = StatusNoPing
	id := uint16(randUint(1 << 16))
	var total time.Duration
	for seq := 1; seq <= max(1, o.Count) && ctx.Err() == nil; seq++ {
		start := time.Now()
		if _, err := conn.Write(s.seal(echoRequest(o.Source, o.Target, id, uint16(seq)))); err != nil {
			res.Err = err
			break
		}
		res.Sent++
		_ = conn.SetReadDeadline(start.Add(o.Timeout))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			p, err := s.open(buf[:n])
			if err != nil {
				continue
			}
			if got, ok := parseEchoReply(p, o.Target, id); ok && got == uint16(seq) {
				rtt := time.Since(start)
				res.Received++
				total += rtt
				if res.MinRTT == 0 || rtt < res.MinRTT {
					res.MinRTT = rtt
				}
				break
			}
		}
	}
	if res.Received > 0 {
		res.Status = StatusOK
		res.AvgRTT = total / time.Duration(res.Received)
	}
	return res
}

// Run probes endpoints with `jobs` workers. progress, if set, is called after
// each probe with the number of finished probes. Endpoints not reached
// because ctx was cancelled keep StatusSkipped.
func Run(ctx context.Context, k Keys, eps []string, o Options, jobs int, progress func(done int, r Result)) []Result {
	results := make([]Result, len(eps))
	for i, e := range eps {
		results[i] = Result{Endpoint: e}
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < max(1, jobs); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				r := Probe(ctx, k, eps[i], o)
				mu.Lock()
				results[i] = r
				done++
				if progress != nil {
					progress(done, r)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for i := range eps {
		select {
		case idx <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(idx)
	wg.Wait()
	return results
}
