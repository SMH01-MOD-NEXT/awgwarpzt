// Package export writes one client config per endpoint into a ZIP archive so
// that every candidate endpoint can be tried on the target device.
package export

import (
	"archive/zip"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

// Folder names inside the archive.
const (
	DirPassed  = "passed"     // answered the Zero Trust handshake during the scan
	DirSilent  = "not-passed" // checked but did not answer from the scan host
	IndexFile  = "endpoints.csv"
	maxNameLen = 15 // WireGuard/AmneziaWG tunnel name limit
)

// TunnelName builds a short tunnel/file name for host:port. WireGuard clients
// limit tunnel names to 15 characters, so leading IPv4 octets are dropped
// until the name fits (e.g. 162.159.193.150:8854 -> 193.150-8854).
func TunnelName(host string, port int) string {
	suffix := "-" + strconv.Itoa(port)
	h := strings.NewReplacer("[", "", "]", "", ":", ".").Replace(host)
	parts := strings.Split(h, ".")
	for i := range parts {
		if n := strings.Join(parts[i:], ".") + suffix; len(n) <= maxNameLen {
			return n
		}
	}
	n := parts[len(parts)-1] + suffix
	if len(n) > maxNameLen {
		n = n[len(n)-maxNameLen:]
	}
	return n
}

// WriteZip renders a config for every candidate with base options and writes
// them plus an index CSV into w. It returns the number of configs written.
func WriteZip(w io.Writer, d *warp.Device, base config.Options, cands []endpoints.Candidate, now time.Time) (int, error) {
	zw := zip.NewWriter(w)
	used := map[string]bool{}
	var index strings.Builder
	index.WriteString("file,endpoint,handshake_passed,verified\n")
	for _, c := range cands {
		opts := base
		opts.Endpoint, opts.Port = c.Host, c.Port
		conf, err := config.Render(d, opts)
		if err != nil {
			return 0, fmt.Errorf("%s:%d: %w", c.Host, c.Port, err)
		}
		name := TunnelName(c.Host, c.Port)
		for i := 2; used[name]; i++ {
			name = TunnelName(c.Host, c.Port)
			tag := "_" + strconv.Itoa(i)
			if len(name)+len(tag) > maxNameLen {
				name = name[len(name)+len(tag)-maxNameLen:]
			}
			name += tag
		}
		used[name] = true
		dir := DirSilent
		if c.Passed {
			dir = DirPassed
		}
		file := dir + "/" + name + ".conf"
		if err := writeEntry(zw, file, []byte(conf), now); err != nil {
			return 0, err
		}
		fmt.Fprintf(&index, "%s,%s:%d,%t,%t\n", file, c.Host, c.Port, c.Passed, c.Verified)
	}
	if err := writeEntry(zw, IndexFile, []byte(index.String()), now); err != nil {
		return 0, err
	}
	return len(cands), zw.Close()
}

func writeEntry(zw *zip.Writer, name string, data []byte, now time.Time) error {
	h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now}
	h.SetMode(0o600) // configs contain the WireGuard private key
	f, err := zw.CreateHeader(h)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}
