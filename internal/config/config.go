// Package config renders WireGuard, AmneziaWG and WireSock client configs for a
// registered WARP device, mirroring ProtonVPN-Next-WEB src/lib/warp-formats.js.
package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/awg"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

// Supported output formats.
const (
	FormatAmneziaWG = "amneziawg"
	FormatWireSock  = "wiresock"
	FormatWireGuard = "wireguard"
)

// Options controls config rendering.
type Options struct {
	Format   string // one of the Format* constants (default amneziawg)
	Variant  int    // amneziawg masking: 1=QUIC preset, 2=fresh QUIC (default), 3=SIP preset
	Endpoint string // optional endpoint host override
	Port     int    // optional UDP port override (0 keeps the registered port)
}

func baseConfig(d *warp.Device) string {
	addresses := d.AddressV4 + "/32"
	if d.AddressV6 != "" {
		addresses += ", " + d.AddressV6 + "/128"
	}
	reserved := make([]string, len(d.Reserved))
	for i, n := range d.Reserved {
		reserved[i] = strconv.Itoa(n)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + d.PrivateKey + "\n")
	b.WriteString("Address = " + addresses + "\n")
	b.WriteString("DNS = 1.1.1.1\n")
	b.WriteString("MTU = 1280\n\n")
	b.WriteString("[Peer]\n")
	b.WriteString("PublicKey = " + d.PublicKey + "\n")
	b.WriteString("Endpoint = " + d.Endpoint + "\n")
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	b.WriteString("PersistentKeepalive = 25\n")
	b.WriteString("Reserved = " + strings.Join(reserved, ", ") + "\n")
	return b.String()
}

func applyEndpoint(conf, host string, port int) string {
	lines := strings.Split(conf, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "Endpoint = ") {
			continue
		}
		cur := strings.TrimPrefix(line, "Endpoint = ")
		idx := strings.LastIndex(cur, ":")
		if idx < 0 {
			continue
		}
		h, p := cur[:idx], cur[idx+1:]
		if host != "" {
			h = host
		}
		if port != 0 {
			p = strconv.Itoa(port)
		}
		lines[i] = "Endpoint = " + h + ":" + p
	}
	return strings.Join(lines, "\n")
}

func removeReserved(conf string) string {
	lines := strings.Split(conf, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if !strings.HasPrefix(line, "Reserved = ") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// headerValues embeds the 3-byte WARP client_id ("Reserved") into the
// AmneziaWG message headers H1..H4.
//
// Every WireGuard message starts with a 1-byte type followed by 3 reserved
// bytes, and AmneziaWG writes H1..H4 into those 4 bytes as a little-endian
// uint32. H = type | r0<<8 | r1<<16 | r2<<24 therefore makes AmneziaWG send
// exactly the bytes the official WARP client sends. Zero Trust identifies the
// device by these bytes and silently drops packets without them; Cloudflare
// echoes them back, and the same H values match those replies on receive.
// With an all-zero client_id this yields the stock values 1..4.
func headerValues(reserved []int) map[string]string {
	var r [3]uint32
	for i := 0; i < len(reserved) && i < 3; i++ {
		r[i] = uint32(reserved[i]) & 0xff
	}
	m := make(map[string]string, 4)
	for t := uint32(1); t <= 4; t++ {
		m["H"+strconv.Itoa(int(t))] = strconv.FormatUint(uint64(t|r[0]<<8|r[1]<<16|r[2]<<24), 10)
	}
	return m
}

// Render produces a client config for the given device and options.
func Render(d *warp.Device, opts Options) (string, error) {
	if d == nil {
		return "", fmt.Errorf("no device")
	}
	if opts.Format == "" {
		opts.Format = FormatAmneziaWG
	}
	if opts.Variant == 0 {
		opts.Variant = 2
	}
	host, err := endpoints.NormalizeHost(opts.Endpoint)
	if err != nil {
		return "", err
	}
	if opts.Port < 0 || opts.Port > 65535 {
		return "", fmt.Errorf("invalid port %d", opts.Port)
	}
	conf := applyEndpoint(baseConfig(d), host, opts.Port)
	switch opts.Format {
	case FormatWireGuard:
		// Plain WireGuard has no Reserved field; keep it as a comment for clients
		// that support it (xray, sing-box). Zero Trust drops handshakes without it.
		return strings.Replace(conf, "\nReserved = ", "\n# Reserved = ", 1), nil
	case FormatAmneziaWG, FormatWireSock:
		var masking string
		if opts.Format == FormatWireSock {
			masking = "Id = www.cloudflare.com\nIp = quic\nIb = curl"
		} else {
			switch opts.Variant {
			case 1:
				masking = awg.QUICPreset()
			case 2:
				if masking, err = awg.GenerateI1("www.cloudflare.com"); err != nil {
					return "", err
				}
			case 3:
				masking = awg.SIPPreset()
			default:
				return "", fmt.Errorf("unknown variant %d", opts.Variant)
			}
		}
		conf = removeReserved(conf)
		hdr := headerValues(d.Reserved)
		var base strings.Builder
		for _, p := range awg.WarpAWG2 {
			v := p.Value
			if h, ok := hdr[p.Key]; ok {
				v = h
			}
			base.WriteString(p.Key + " = " + v + "\n")
		}
		return strings.Replace(conf, "[Peer]", base.String()+masking+"\n\n[Peer]", 1), nil
	default:
		return "", fmt.Errorf("unknown format %q", opts.Format)
	}
}
