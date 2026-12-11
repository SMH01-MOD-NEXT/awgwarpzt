// Package awg generates AmneziaWG obfuscation material for Cloudflare WARP.
//
// The QUIC Initial generator and the fixed AWG2 parameters are ported from
// ProtonVPN-Next-WEB (src/lib/quic.js, src/lib/warp-formats.js) and verified
// byte-for-byte against the reference implementation (see awg_test.go).
package awg

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// Param is a single "Key = Value" directive in a WireGuard-style config.
type Param struct{ Key, Value string }

// WarpAWG2 are the fixed AmneziaWG v2 obfuscation parameters written for the
// Cloudflare WARP and Zero Trust peers, mirrored from the reference generator
// warp-generation-config.github.io (script.js, 2026-12-10).
var WarpAWG2 = []Param{
	{"S1", "0"}, {"S2", "0"}, {"S3", "0"}, {"S4", "0"},
	{"Jc", "6"}, {"Jmin", "10"}, {"Jmax", "50"},
	{"H1", "1"}, {"H2", "2"}, {"H3", "3"}, {"H4", "4"},
}

const tagLength = 16

var quicSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }
func u24(v int) []byte { return []byte{byte(v >> 16), byte(v >> 8), byte(v)} }

// varint encodes v using the QUIC variable-length integer encoding (RFC 9000).
func varint(v int) []byte {
	switch {
	case v < 0x40:
		return []byte{byte(v)}
	case v < 0x4000:
		x := v | 0x4000
		return []byte{byte(x >> 8), byte(x)}
	case v < 0x40000000:
		x := uint32(v) | 0x80000000
		return []byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)}
	default:
		panic("awg: varint value too large")
	}
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// deriveSecret is the TLS 1.3 HKDF-Expand-Label step used by QUIC key derivation.
func deriveSecret(key []byte, length int, label string) []byte {
	labelBytes := []byte("tls13 " + label)
	info := concat(u16(length), []byte{byte(len(labelBytes))}, labelBytes, []byte{0x00, 0x01})
	return hmacSHA256(key, info)[:length]
}

func aesBlock(key, block []byte) []byte {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	out := make([]byte, aes.BlockSize)
	c.Encrypt(out, block)
	return out
}

func clientHello(domain string, random []byte) []byte {
	name := []byte(domain)
	serverNameList := concat(u16(len(name)+3), []byte{0}, u16(len(name)), name)
	sniExtension := concat(u16(0), u16(len(serverNameList)), serverNameList)
	extensions := concat(u16(len(sniExtension)), sniExtension)
	body := concat([]byte{0x03, 0x03}, random, []byte{0, 0, 0, 0}, extensions)
	return concat([]byte{0x01}, u24(len(body)), body)
}

func cryptoFrame(data []byte) []byte {
	return concat([]byte{0x06}, varint(0), varint(len(data)), data)
}

// quicInitial builds an encrypted QUIC Initial packet carrying a TLS ClientHello
// for domain. Randomness is read from r so the result is testable.
func quicInitial(domain string, r io.Reader) ([]byte, error) {
	dcid := make([]byte, 1)
	if _, err := io.ReadFull(r, dcid); err != nil {
		return nil, err
	}
	random := make([]byte, 32)
	if _, err := io.ReadFull(r, random); err != nil {
		return nil, err
	}
	packetNumber := []byte{0}
	payload := cryptoFrame(clientHello(domain, random))
	padding := 0
	if len(packetNumber)+len(payload)+tagLength < 20 {
		padding = 20 - len(packetNumber) - len(payload) - tagLength
	}
	lengthField := varint(len(packetNumber) + len(payload) + padding + tagLength)
	header := concat(
		[]byte{0xc0 | byte(len(packetNumber)-1)},
		[]byte{0, 0, 0, 1},
		[]byte{byte(len(dcid))}, dcid,
		[]byte{0}, // source connection id length
		[]byte{0}, // token length
		lengthField,
		packetNumber,
	)
	initialSecret := hmacSHA256(quicSalt, dcid)
	clientSecret := deriveSecret(initialSecret, 32, "client in")
	key := deriveSecret(clientSecret, 16, "quic key")
	iv := deriveSecret(clientSecret, 12, "quic iv")
	headerProtection := deriveSecret(clientSecret, 16, "quic hp")

	nonce := make([]byte, len(iv))
	copy(nonce, iv)
	for i := 0; i < len(packetNumber); i++ {
		nonce[len(nonce)-1-i] ^= packetNumber[len(packetNumber)-1-i]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext := concat(payload, make([]byte, padding))
	encrypted := gcm.Seal(nil, nonce, plaintext, header)

	sample := encrypted[4-len(packetNumber) : 20-len(packetNumber)]
	mask := aesBlock(headerProtection, sample)
	protectedHeader := make([]byte, len(header))
	copy(protectedHeader, header)
	protectedHeader[0] ^= mask[0] & 0x0f
	pnOffset := len(header) - len(packetNumber)
	for i := 0; i < len(packetNumber); i++ {
		protectedHeader[pnOffset+i] ^= mask[1+i]
	}
	return concat(protectedHeader, encrypted), nil
}

// GenerateI1 returns a fresh "I1 = <b 0x...>" AmneziaWG directive whose payload
// is an encrypted QUIC Initial packet for the given SNI domain.
func GenerateI1(domain string) (string, error) {
	pkt, err := quicInitial(domain, rand.Reader)
	if err != nil {
		return "", err
	}
	return "I1 = <b 0x" + hex.EncodeToString(pkt) + ">", nil
}
