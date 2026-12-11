// Package masque enrolls regular (consumer) Cloudflare WARP devices for the
// MASQUE tunnel and renders mihomo (Clash Meta) configs for them, mirroring
// ProtonVPN-Next-WEB src/lib/warp-masque.js. Zero Trust is not supported.
//
// Security: the P-256 private key is generated locally and only leaves the
// machine inside the rendered config. The device token is stored in the 0600
// profile store and never logged.
package masque

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const regURL = "https://api.cloudflareclient.com/v0a4471/reg"

// Ports accepted by the WARP MASQUE edge.
var Ports = []int{443, 500, 1701, 4500, 4443, 8443, 8095}

// Endpoints are the known WARP MASQUE edge addresses.
var Endpoints = []string{"162.159.198.2", "162.159.197.1"}

// DefaultSNI is the server name used by the official client.
const DefaultSNI = "consumer-masque.cloudflareclient.com"

// DefaultDNS are the in-tunnel resolvers used when none are chosen.
var DefaultDNS = []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}

// Device is an enrolled MASQUE device.
type Device struct {
	PrivateKey string `json:"private_key"`     // SEC1 DER, base64
	PublicKey  string `json:"peer_public_key"` // server P-256 SPKI, base64
	Endpoint   string `json:"endpoint"`        // host announced by the API
	AddressV4  string `json:"address_v4"`
	AddressV6  string `json:"address_v6,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
	Token      string `json:"device_token,omitempty"`
}

var (
	reID    = regexp.MustCompile(`^[a-fA-F0-9-]{36}$`)
	reToken = regexp.MustCompile(`^[\x21-\x7e]+$`) // RE2 caps repeats at 1000; length checked separately
	rePEM   = regexp.MustCompile(`-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s`)
)

// RegURL returns the registration URL, honoring AWGWARPZT_MASQUE_REG_URL.
func RegURL() string {
	if v := os.Getenv("AWGWARPZT_MASQUE_REG_URL"); v != "" {
		return v
	}
	return regURL
}

type regResult struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host string `json:"host"`
				V4   string `json:"v4"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

func call(ctx context.Context, client *http.Client, method, u, token string, body any) (*regResult, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("User-Agent", "WARP for Android")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("MASQUE %s failed: HTTP %d", strings.ToLower(method), resp.StatusCode)
	}
	var out regResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ValidatePeerKey checks that key is a base64 P-256 SPKI public key.
func ValidatePeerKey(key string) error {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return errors.New("invalid MASQUE peer key")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return errors.New("invalid MASQUE peer key")
	}
	if k, ok := pub.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return errors.New("MASQUE peer key is not P-256")
	}
	return nil
}

// Register creates a consumer WARP device and switches it to the MASQUE
// tunnel with a fresh P-256 key (POST /reg, then PATCH /reg/{id}).
func Register(ctx context.Context, client *http.Client) (*Device, error) {
	u := RegURL()
	if !strings.HasPrefix(u, "https://") {
		return nil, errors.New("registration URL must use https")
	}
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		return nil, err
	}
	sec1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		return nil, err
	}
	created, err := call(ctx, client, http.MethodPost, u, "", map[string]any{
		"key":          base64.StdEncoding.EncodeToString(wg.PublicKey().Bytes()),
		"key_type":     "curve25519",
		"tunnel_type":  "wireguard",
		"install_id":   "",
		"fcm_token":    "",
		"tos":          time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		"model":        "PC",
		"locale":       "en_US",
		"warp_enabled": true,
	})
	if err != nil {
		return nil, err
	}
	if !reID.MatchString(created.ID) || !reToken.MatchString(created.Token) || len(created.Token) > 4096 {
		return nil, errors.New("invalid MASQUE registration identity")
	}
	enrolled, err := call(ctx, client, http.MethodPatch, u+"/"+created.ID, created.Token, map[string]any{
		"key":         base64.StdEncoding.EncodeToString(spki),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	})
	if err != nil {
		return nil, err
	}
	return toDevice(base64.StdEncoding.EncodeToString(sec1), created, enrolled)
}

func toDevice(priv string, created, r *regResult) (*Device, error) {
	if len(r.Config.Peers) == 0 {
		return nil, errors.New("invalid MASQUE response: no peers")
	}
	peer := r.Config.Peers[0]
	pub := rePEM.ReplaceAllString(peer.PublicKey, "")
	if err := ValidatePeerKey(pub); err != nil {
		return nil, err
	}
	ip := r.Config.Interface.Addresses
	if a, err := netip.ParseAddr(ip.V4); err != nil || !a.Is4() {
		return nil, errors.New("invalid MASQUE addresses")
	}
	if ip.V6 != "" {
		if a, err := netip.ParseAddr(ip.V6); err != nil || !a.Is6() {
			return nil, errors.New("invalid MASQUE addresses")
		}
	}
	host := peer.Endpoint.V4
	if host == "" {
		host = peer.Endpoint.Host
	}
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[:i], ":") {
		host = host[:i]
	}
	return &Device{
		PrivateKey: priv, PublicKey: pub, Endpoint: host,
		AddressV4: ip.V4, AddressV6: ip.V6,
		DeviceID: created.ID, Token: created.Token,
	}, nil
}

// Options controls MASQUE config rendering.
type Options struct {
	Server string   // edge address; empty uses Endpoints[0]
	Port   int      // one of Ports; 0 means 443
	SNI    string   // empty uses DefaultSNI
	DNS    []string // empty uses DefaultDNS
}

var reHost = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

// Render produces a mihomo config with a QUIC (HTTP/3) and an HTTP/2 MASQUE
// proxy; the HTTP/2 one is a fallback for networks that block UDP.
func Render(d *Device, o Options) (string, error) {
	if d == nil {
		return "", errors.New("no device")
	}
	if err := ValidatePeerKey(d.PublicKey); err != nil {
		return "", err
	}
	if o.Server == "" {
		o.Server = Endpoints[0]
	}
	o.Server = strings.Trim(o.Server, "[]")
	if _, err := netip.ParseAddr(o.Server); err != nil && !reHost.MatchString(o.Server) {
		return "", fmt.Errorf("invalid MASQUE server %q", o.Server)
	}
	if o.Port == 0 {
		o.Port = 443
	}
	if !slices.Contains(Ports, o.Port) {
		return "", fmt.Errorf("invalid MASQUE port %d", o.Port)
	}
	if o.SNI == "" {
		o.SNI = DefaultSNI
	}
	if !reHost.MatchString(o.SNI) {
		return "", fmt.Errorf("invalid SNI %q", o.SNI)
	}
	if len(o.DNS) == 0 {
		o.DNS = DefaultDNS
	}
	dns := make([]string, len(o.DNS))
	for i, s := range o.DNS {
		if _, err := netip.ParseAddr(s); err != nil {
			return "", fmt.Errorf("invalid DNS server %q", s)
		}
		dns[i] = strconv.Quote(s)
	}
	q := strconv.Quote
	var b strings.Builder
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nipv6: true\nproxies:\n")
	for _, p := range []struct{ name, network string }{{"WARP-MASQUE", "quic"}, {"WARP-MASQUE-H2", "h2"}} {
		b.WriteString("  - name: " + p.name + "\n")
		b.WriteString("    type: masque\n")
		b.WriteString("    server: " + q(o.Server) + "\n")
		b.WriteString("    port: " + strconv.Itoa(o.Port) + "\n")
		b.WriteString("    private-key: " + q(d.PrivateKey) + "\n")
		b.WriteString("    public-key: " + q(d.PublicKey) + "\n")
		b.WriteString("    ip: " + q(d.AddressV4) + "\n")
		if d.AddressV6 != "" {
			b.WriteString("    ipv6: " + q(d.AddressV6) + "\n")
		}
		b.WriteString("    mtu: 1280\n    udp: true\n")
		b.WriteString("    network: " + p.network + "\n")
		b.WriteString("    sni: " + o.SNI + "\n")
		b.WriteString("    uri: https://cloudflareaccess.com\n")
		b.WriteString("    remote-dns-resolve: true\n")
		b.WriteString("    dns: [" + strings.Join(dns, ", ") + "]\n")
	}
	b.WriteString("proxy-groups:\n  - name: WARP-select\n    type: select\n    proxies: [WARP-MASQUE, WARP-MASQUE-H2]\nrules:\n  - MATCH,WARP-select\n")
	return b.String(), nil
}
