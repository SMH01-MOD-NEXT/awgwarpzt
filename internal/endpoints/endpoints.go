// Package endpoints holds the public WARP endpoint/port catalog and host
// validation, ported from ProtonVPN-Next-WEB (src/lib/warp-endpoints.js).
// These are candidate values only, not connectivity results, and custom hosts
// are configuration data that is never used as a registration URL.
package endpoints

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// OfficialPorts are Cloudflare's documented WARP UDP ports.
var OfficialPorts = []int{2408, 500, 1701, 4500}

// Ports is the full candidate UDP port list.
var Ports = []int{500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886}

var communityPrefixes = []string{"162.159.192.", "162.159.195.", "8.6.112.", "8.34.70.", "8.34.146.", "8.35.211.", "8.39.125.", "8.39.204.", "8.39.214.", "8.47.69.", "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99."}

// Endpoints returns the public candidate endpoint IP catalog.
func Endpoints() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for n := 0; n < 256; n++ {
		add("162.159.193." + strconv.Itoa(n))
	}
	for _, prefix := range communityPrefixes {
		for n := 1; n <= 10; n++ {
			add(prefix + strconv.Itoa(n))
		}
	}
	return out
}

// ValidatePort reports whether port is a known WARP UDP port.
func ValidatePort(port int) bool {
	for _, p := range Ports {
		if p == port {
			return true
		}
	}
	return false
}

var (
	reIPv4   = regexp.MustCompile(`^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$`)
	reHost   = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	reForbid = regexp.MustCompile(`[\s/@?#\\]`)
	reNum    = regexp.MustCompile(`^[0-9.]+$`)
	reHex6   = regexp.MustCompile(`^[a-fA-F0-9:]+$`)
)

// NormalizeHost validates and normalizes a custom endpoint host (IPv4, IPv6 or
// hostname). An empty input returns an empty string with no error.
func NormalizeHost(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(value) > 253 || value != strings.TrimSpace(value) || reForbid.MatchString(value) {
		return "", errors.New("invalid endpoint")
	}
	if strings.Contains(value, ":") {
		host := strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		if !reHex6.MatchString(host) || !strings.Contains(host, ":") {
			return "", errors.New("invalid IPv6 endpoint")
		}
		return "[" + host + "]", nil
	}
	if reNum.MatchString(value) {
		if !reIPv4.MatchString(value) {
			return "", errors.New("invalid IPv4 endpoint")
		}
		for _, oct := range strings.Split(value, ".") {
			n, _ := strconv.Atoi(oct)
			if n > 255 || (len(oct) > 1 && oct[0] == '0') {
				return "", errors.New("invalid IPv4 endpoint")
			}
		}
		return value, nil
	}
	if !reHost.MatchString(value) {
		return "", errors.New("invalid endpoint hostname")
	}
	return strings.ToLower(value), nil
}
