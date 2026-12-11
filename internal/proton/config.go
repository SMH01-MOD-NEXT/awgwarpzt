package proton

import (
	"embed"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/awg"
)

// Interface constants from src/lib/conf.js.
const (
	ClientAddress   = "10.2.0.2/32"
	ClientAddressV6 = "2a07:b944::2:2/128"
	MTU             = 1280
	DefaultPort     = 51820
	Keepalive       = 25
)

// DNS servers inside the Proton tunnel.
var (
	DNS   = []string{"10.2.0.1"}
	DNSv6 = []string{"2a07:b944::2:1"}
)

// Ports Proton WireGuard servers listen on.
var Ports = []int{51820, 443, 88, 1194, 1224, 4500, 4569, 5060, 5995, 80}

// Obfuscation presets (src/lib/awg.js). WARP parameters do not work with
// Proton servers, which only tolerate junk packets and the I1 signature.
const (
	PresetNone   = "none"   // plain WireGuard
	PresetOff    = "off"    // AWG keys present, junk disabled
	PresetLow    = "low"    // VPN-Next default
	PresetMedium = "medium" //
	PresetHigh   = "high"   //
)

// Presets lists the obfuscation presets in menu order.
var Presets = []string{PresetNone, PresetOff, PresetLow, PresetMedium, PresetHigh}

// DefaultPreset matches the app default.
const DefaultPreset = PresetLow

//go:embed presets/i1_*.txt
var presetFS embed.FS

var reKey = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// I1Presets returns the QUIC-like I1 signatures from src/lib/i1.js.
func I1Presets() []string {
	var out []string
	for i := 1; ; i++ {
		b, err := presetFS.ReadFile("presets/i1_" + strconv.Itoa(i) + ".txt")
		if err != nil {
			return out
		}
		out = append(out, "<b 0x"+strings.TrimSpace(string(b))+">")
	}
}

// Params returns the AWG parameters for a preset; i1 is a 1-based index into
// I1Presets (0 picks one at random to vary the fingerprint).
func Params(preset string, i1 int) ([]awg.Param, error) {
	jc, jmin, jmax := "3", "1", "3"
	switch preset {
	case PresetNone:
		return nil, nil
	case PresetOff:
		jc, jmin, jmax = "0", "0", "0"
	case PresetLow, "":
	case PresetMedium:
		jc, jmin, jmax = "10", "50", "100"
	case PresetHigh:
		jc, jmin, jmax = "20", "400", "800"
	default:
		return nil, fmt.Errorf("unknown Proton preset %q", preset)
	}
	sigs := I1Presets()
	if len(sigs) == 0 {
		return nil, errors.New("no I1 presets embedded")
	}
	if i1 < 0 || i1 > len(sigs) {
		return nil, fmt.Errorf("I1 preset must be 1-%d", len(sigs))
	}
	if i1 == 0 {
		i1 = randomIndex(len(sigs)) + 1
	}
	return []awg.Param{
		{Key: "Jc", Value: jc}, {Key: "Jmin", Value: jmin}, {Key: "Jmax", Value: jmax},
		{Key: "S1", Value: "0"}, {Key: "S2", Value: "0"}, {Key: "S3", Value: "0"}, {Key: "S4", Value: "0"},
		{Key: "H1", Value: "1"}, {Key: "H2", Value: "2"}, {Key: "H3", Value: "3"}, {Key: "H4", Value: "4"},
		{Key: "I1", Value: sigs[i1-1]},
	}, nil
}

// Options control Render.
type Options struct {
	Preset string   // one of Presets; empty means DefaultPreset
	I1     int      // 1-based I1 preset, 0 = random
	Port   int      // one of Ports; 0 means DefaultPort
	DNS    []string // empty means Proton DNS
	IPv6   bool     // add the IPv6 tunnel address and route
	NoLAN  bool     // route everything except private ranges
}

// Render builds a WireGuard / AmneziaWG config for a Proton server.
func Render(a *Account, s Server, o Options) (string, error) {
	if a == nil || !reKey.MatchString(a.PrivateKey) {
		return "", errors.New("Proton account has no valid WireGuard key")
	}
	if !reKey.MatchString(s.PublicKey) {
		return "", errors.New("invalid server public key")
	}
	ip, err := netip.ParseAddr(s.EntryIP)
	if err != nil {
		return "", errors.New("invalid server entry IP")
	}
	port := o.Port
	if port == 0 {
		port = DefaultPort
	}
	if !slices.Contains(Ports, port) {
		return "", fmt.Errorf("port %d is not served by Proton", port)
	}
	preset := o.Preset
	if preset == "" {
		preset = DefaultPreset
	}
	params, err := Params(preset, o.I1)
	if err != nil {
		return "", err
	}
	dnsList := o.DNS
	if len(dnsList) == 0 {
		dnsList = slices.Clone(DNS)
		if o.IPv6 {
			dnsList = append(dnsList, DNSv6...)
		}
	}
	for _, d := range dnsList {
		if _, err := netip.ParseAddr(d); err != nil {
			return "", fmt.Errorf("invalid DNS server %q", d)
		}
	}
	addr := ClientAddress
	allowed := "0.0.0.0/0"
	if o.IPv6 {
		addr += ", " + ClientAddressV6
		allowed += ", ::/0"
	}
	if o.NoLAN {
		allowed = LANExcluded
	}
	var b strings.Builder
	line := func(k, v string) { b.WriteString(k + " = " + v + "\n") }
	b.WriteString("[Interface]\n")
	line("PrivateKey", a.PrivateKey)
	line("Address", addr)
	line("DNS", strings.Join(dnsList, ", "))
	line("MTU", strconv.Itoa(MTU))
	for _, p := range params {
		line(p.Key, p.Value)
	}
	b.WriteString("\n[Peer]\n")
	line("PublicKey", s.PublicKey)
	line("Endpoint", netip.AddrPortFrom(ip, uint16(port)).String())
	line("AllowedIPs", allowed)
	line("PersistentKeepalive", strconv.Itoa(Keepalive))
	return b.String(), nil
}

// LANExcluded routes all public IPv4/IPv6 space while leaving private and
// link-local ranges outside the tunnel (src/lib/conf.js LAN_EXCLUDED_IPS).
var LANExcluded = strings.Join([]string{
	"1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4",
	"32.0.0.0/3", "64.0.0.0/3", "96.0.0.0/4", "112.0.0.0/5", "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8",
	"128.0.0.0/3", "160.0.0.0/5", "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10", "169.192.0.0/11",
	"169.224.0.0/12", "169.240.0.0/13", "169.248.0.0/14", "169.252.0.0/15", "169.255.0.0/16",
	"170.0.0.0/7", "172.0.0.0/12", "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8",
	"174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13", "192.169.0.0/16",
	"192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8",
	"194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4", "224.0.0.0/4",
	"::/1", "8000::/2", "c000::/3", "e000::/4", "f000::/5", "f800::/6", "fe00::/9", "fec0::/10", "ff00::/8",
}, ", ")
