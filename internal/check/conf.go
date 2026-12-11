// Package check tests a generated WireGuard / AmneziaWG config end to end:
// it brings the tunnel up in user space (amneziawg-go + gVisor netstack, no
// root or TUN device), then measures the handshake, ICMP ping through the
// tunnel, an HTTP response, the exit IP and an Ookla speedtest.
package check

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// Conf is the subset of a wg-quick / AmneziaWG config needed for a test.
type Conf struct {
	PrivateKey   string // base64
	Addresses    []netip.Prefix
	DNS          []netip.Addr
	MTU          int
	AWG          []KV // amneziawg-go UAPI keys (jc, jmin, ..., i5), in file order
	PublicKey    string
	PresharedKey string
	Endpoint     string // host:port
	AllowedIPs   []netip.Prefix
	Keepalive    int
	Ignored      []string // keys the tester does not use (WireSock extras etc.)
}

// KV is an ordered key/value pair.
type KV struct{ Key, Value string }

// awgKeys maps config keys (lower case) to amneziawg-go UAPI keys.
var awgKeys = map[string]string{
	"jc": "jc", "jmin": "jmin", "jmax": "jmax", "s1": "s1", "s2": "s2",
	"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4",
	"i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5",
	"j1": "j1", "j2": "j2", "j3": "j3", "itime": "itime",
}

// Keys that only matter to wg-quick or other clients and are safe to skip.
var passiveKeys = map[string]bool{
	"table": true, "preup": true, "postup": true, "predown": true, "postdown": true,
	"saveconfig": true, "fwmark": true, "listenport": true,
}

const defaultMTU = 1280

func lineErr(n int, format string, args ...any) error {
	return fmt.Errorf(i18n.T("check_err_line"), n, fmt.Sprintf(format, args...))
}

// ParseConf reads a config with one [Interface] and one [Peer] section.
func ParseConf(r io.Reader) (*Conf, error) {
	c := &Conf{MTU: defaultMTU}
	section := ""
	peers := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20) // I1 lines can be several KB
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peers++
				if peers > 1 {
					return nil, lineErr(n, "%s", i18n.T("check_err_one_peer"))
				}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, lineErr(n, "%q", line)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		var err error
		switch section {
		case "interface":
			err = c.setInterface(key, val)
		case "peer":
			err = c.setPeer(key, val)
		default:
			err = errors.New(i18n.T("check_err_no_section"))
		}
		if err != nil {
			return nil, lineErr(n, "%s: %v", strings.TrimSpace(k), err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return c, c.validate()
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefixes(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range splitList(v) {
		if !strings.Contains(p, "/") {
			a, err := netip.ParseAddr(p)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		out = append(out, pf)
	}
	return out, nil
}

func (c *Conf) setInterface(key, val string) error {
	switch key {
	case "privatekey":
		c.PrivateKey = val
	case "address":
		ps, err := parsePrefixes(val)
		if err != nil {
			return err
		}
		c.Addresses = append(c.Addresses, ps...)
	case "dns":
		for _, d := range splitList(val) {
			a, err := netip.ParseAddr(d)
			if err != nil {
				continue // search domains are allowed by wg-quick; not needed here
			}
			c.DNS = append(c.DNS, a)
		}
	case "mtu":
		m, err := strconv.Atoi(val)
		if err != nil || m < 576 || m > 9000 {
			return fmt.Errorf("%q", val)
		}
		c.MTU = m
	case "s3", "s4":
		// AWG 2.0 padding of cookie / transport packets; the bundled
		// amneziawg-go release only knows S1/S2, so only zero is accepted.
		if val != "0" {
			return errors.New(i18n.T("check_err_s34"))
		}
	default:
		if uk, ok := awgKeys[key]; ok {
			c.AWG = append(c.AWG, KV{uk, val})
		} else if !passiveKeys[key] {
			c.Ignored = append(c.Ignored, key)
		}
	}
	return nil
}

func (c *Conf) setPeer(key, val string) error {
	switch key {
	case "publickey":
		c.PublicKey = val
	case "presharedkey":
		c.PresharedKey = val
	case "endpoint":
		c.Endpoint = val
	case "allowedips":
		ps, err := parsePrefixes(val)
		if err != nil {
			return err
		}
		c.AllowedIPs = append(c.AllowedIPs, ps...)
	case "persistentkeepalive":
		if val == "off" {
			return nil
		}
		k, err := strconv.Atoi(val)
		if err != nil || k < 0 || k > 65535 {
			return fmt.Errorf("%q", val)
		}
		c.Keepalive = k
	default:
		c.Ignored = append(c.Ignored, key)
	}
	return nil
}

func (c *Conf) validate() error {
	missing := func(k string) error { return fmt.Errorf(i18n.T("check_err_missing"), k) }
	switch {
	case c.PrivateKey == "":
		return missing("PrivateKey")
	case len(c.Addresses) == 0:
		return missing("Address")
	case c.PublicKey == "":
		return missing("PublicKey")
	case c.Endpoint == "":
		return missing("Endpoint")
	}
	if len(c.AllowedIPs) == 0 {
		c.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	}
	for _, k := range []struct{ name, v string }{{"PrivateKey", c.PrivateKey}, {"PublicKey", c.PublicKey}, {"PresharedKey", c.PresharedKey}} {
		if k.v == "" {
			continue
		}
		if _, err := keyHex(k.v); err != nil {
			return fmt.Errorf("%s: %w", k.name, err)
		}
	}
	return nil
}

// keyHex converts a base64 WireGuard key into the hex form used by UAPI.
func keyHex(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return "", errors.New(i18n.T("check_err_key"))
	}
	return hex.EncodeToString(b), nil
}

// UAPI renders the amneziawg-go configuration for the resolved endpoint.
// The result contains the private key: never log it.
func (c *Conf) UAPI(endpoint netip.AddrPort) string {
	var b strings.Builder
	priv, _ := keyHex(c.PrivateKey)
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	for _, kv := range c.AWG {
		fmt.Fprintf(&b, "%s=%s\n", kv.Key, kv.Value)
	}
	pub, _ := keyHex(c.PublicKey)
	fmt.Fprintf(&b, "public_key=%s\n", pub)
	if c.PresharedKey != "" {
		psk, _ := keyHex(c.PresharedKey)
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.Keepalive)
	}
	for _, p := range c.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	return b.String()
}

// LocalAddrs returns the interface addresses without prefix lengths.
func (c *Conf) LocalAddrs() []netip.Addr {
	out := make([]netip.Addr, 0, len(c.Addresses))
	for _, p := range c.Addresses {
		out = append(out, p.Addr())
	}
	return out
}
