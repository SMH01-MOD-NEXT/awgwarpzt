// Package config renders WireGuard, AmneziaWG and WireSock client configs for a
// registered WARP device, mirroring ProtonVPN-Next-WEB src/lib/warp-formats.js.
package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/awg"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/dns"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

// Supported output formats.
const (
	FormatAmneziaWG = "amneziawg"
	FormatWireSock  = "wiresock"
	FormatWireGuard = "wireguard"
)

// legacyEngageHost is the generic WARP hostname stored by profiles created
// before v4 endpoint selection; it resolves to the consumer range, which never
// answers Zero Trust handshakes.
const legacyEngageHost = "engage.cloudflareclient.com"

// DefaultZTEndpoint replaces legacyEngageHost in old profiles.
const DefaultZTEndpoint = "162.159.193.4"

// Options controls config rendering.
type Options struct {
	Format   string   // one of the Format* constants (default amneziawg)
	Variant  int      // amneziawg masking: 1=QUIC preset, 2=fresh QUIC (default), 3=SIP preset
	Endpoint string   // optional endpoint host override
	Port     int      // optional UDP port override (0 keeps the registered port)
	DNS      []string // DNS servers (IP addresses); empty means the default preset
}

func baseConfig(d *warp.Device, servers []string) string {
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
	b.WriteString("DNS = " + strings.Join(servers, ", ") + "\n")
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
	servers := opts.DNS
	if len(servers) == 0 {
		p, _ := dns.Find(dns.Default)
		servers = p.Servers
	}
	if err := dns.Validate(servers); err != nil {
		return "", err
	}
	if host == "" && !d.Consumer && strings.HasPrefix(d.Endpoint, legacyEngageHost+":") {
		host = DefaultZTEndpoint
	}
	// Zero Trust answers handshakes with reserved = 0 and replies to data
	// packets carrying the client_id with a 16-byte 0xCF error instead of
	// forwarding them, so Reserved is never emitted.
	conf := removeReserved(applyEndpoint(baseConfig(d, servers), host, opts.Port))
	switch opts.Format {
	case FormatWireGuard:
		return conf, nil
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
		// H1..H4 stay at the stock 1..4: Zero Trust only accepts packets whose
		// reserved bytes are zero (see removeReserved).
		var base strings.Builder
		for _, p := range awg.WarpAWG2 {
			base.WriteString(p.Key + " = " + p.Value + "\n")
		}
		return strings.Replace(conf, "[Peer]", base.String()+masking+"\n\n[Peer]", 1), nil
	default:
		return "", fmt.Errorf("unknown format %q", opts.Format)
	}
}
