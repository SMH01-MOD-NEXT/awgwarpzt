// Package dns holds the DNS server presets offered when rendering configs.
//
// Smart DNS services answer queries for geo-blocked sites (Gemini, ChatGPT,
// Claude, ...) with the address of their own proxy abroad, so the site sees
// the proxy instead of the client. Lists were collected in December 2026 from
// the services' own pages, the 4PDA "DNS Club" thread and the DnsSwitch preset
// list; such services change addresses often, so a custom entry is supported.
package dns

import (
	"errors"
	"net"
	"strings"
)

// Group classifies a preset.
type Group string

// Preset groups.
const (
	GroupPublic Group = "public" // general-purpose public resolvers
	GroupFilter Group = "filter" // ad, malware or family filtering
	GroupSmart  Group = "smart"  // smart DNS for geo-blocked services
)

// Preset is a named set of DNS servers. The purpose text lives in the locale
// files under "dns_purpose_<ID>".
type Preset struct {
	ID      string
	Name    string
	Group   Group
	Servers []string
}

// Default is the preset used when the user does not choose one.
const Default = "cloudflare"

// Presets lists the available DNS presets in menu order.
var Presets = []Preset{
	{"cloudflare", "Cloudflare", GroupPublic, []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}},
	{"google", "Google", GroupPublic, []string{"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"}},
	{"quad9", "Quad9", GroupPublic, []string{"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"}},
	{"controld", "Control D", GroupPublic, []string{"76.76.2.0", "76.76.10.0"}},
	{"adguard-unfiltered", "AdGuard (no filtering)", GroupPublic, []string{"94.140.14.140", "94.140.14.141"}},
	{"yandex", "Yandex", GroupPublic, []string{"77.88.8.8", "77.88.8.1"}},

	{"cloudflare-security", "Cloudflare Security", GroupFilter, []string{"1.1.1.2", "1.0.0.2"}},
	{"cloudflare-family", "Cloudflare Family", GroupFilter, []string{"1.1.1.3", "1.0.0.3"}},
	{"adguard", "AdGuard", GroupFilter, []string{"94.140.14.14", "94.140.15.15"}},
	{"adguard-family", "AdGuard Family", GroupFilter, []string{"94.140.14.15", "94.140.15.16"}},
	{"controld-ads", "Control D (ads + trackers)", GroupFilter, []string{"76.76.2.2", "76.76.10.2"}},
	{"opendns", "OpenDNS", GroupFilter, []string{"208.67.222.222", "208.67.220.220"}},
	{"opendns-family", "OpenDNS FamilyShield", GroupFilter, []string{"208.67.222.123", "208.67.220.123"}},
	{"yandex-safe", "Yandex Safe", GroupFilter, []string{"77.88.8.88", "77.88.8.2"}},

	{"bezmezhau", "Bezmezhau", GroupSmart, []string{"181.215.40.49", "31.58.216.201"}},
	{"geohide", "GeoHide (RU)", GroupSmart, []string{"159.194.200.33", "37.230.192.51", "193.233.112.67", "193.233.112.68"}},
	{"geohide-eu", "GeoHide (EU)", GroupSmart, []string{"143.20.64.192", "45.13.237.213", "5.175.161.40", "5.175.161.3"}},
	{"comss", "Comss.one", GroupSmart, []string{"83.220.169.155", "212.109.195.93", "195.133.25.16"}},
	{"astracat", "Astracat", GroupSmart, []string{"135.106.217.200"}},
	{"xyz", "XyZ DNS", GroupSmart, []string{"109.120.137.190"}},
	{"malw", "Malw.link", GroupSmart, []string{"95.216.204.218", "80.253.249.40"}},
	{"zapret", "Zapret DNS", GroupSmart, []string{"83.217.211.149"}},
	{"dns-ai", "DNS-AI", GroupSmart, []string{"192.144.59.14", "186.246.49.127"}},
	{"xbox", "Xbox DNS", GroupSmart, []string{"111.88.96.50", "111.88.96.51"}},
}

// Find returns the preset with the given ID.
func Find(id string) (Preset, bool) {
	for _, p := range Presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// ParseList parses a comma or space separated list of IP addresses.
func ParseList(s string) ([]string, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\t' })
	if len(fields) == 0 {
		return nil, errors.New("empty DNS list")
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		ip := net.ParseIP(f)
		if ip == nil {
			return nil, errors.New("invalid DNS address: " + f)
		}
		out = append(out, ip.String())
	}
	return out, nil
}

// Validate checks that every entry is an IP address.
func Validate(servers []string) error {
	for _, s := range servers {
		if net.ParseIP(s) == nil {
			return errors.New("invalid DNS address: " + s)
		}
	}
	return nil
}
