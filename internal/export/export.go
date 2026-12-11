// Package export writes client configs into a ZIP archive or a folder: one
// config per endpoint or server, so that every candidate can be tried on the
// target device, plus an index CSV.
package export

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

// Folder and file names inside the archive.
const (
	DirPassed     = "passed"     // answered the Zero Trust handshake during the scan
	DirSilent     = "not-passed" // checked but did not answer from the scan host
	DirEndpoints  = "endpoints"  // WARP catalogue addresses
	RegisteredTun = "registered" // WARP: the endpoint returned at registration
	IndexFile     = "endpoints.csv"
	maxNameLen    = 15 // WireGuard/AmneziaWG tunnel name limit
)

// Entry is one config of an archive or folder.
type Entry struct {
	Dir      string // folder inside the archive, "" = top level
	Name     string // tunnel name (file name without .conf); made unique
	Endpoint string // host:port for the index
	Info     string // free-form index column
	Conf     string
}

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

// SafeName turns s into a valid tunnel name: ASCII letters, digits and
// "._=+-" only, at most 15 characters ("NL-FREE#12" -> "NL-FREE-12").
func SafeName(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._=+-", r)
		if !ok {
			r = '-'
		}
		if r == '-' {
			if dash {
				continue
			}
			dash = true
		} else {
			dash = false
		}
		b.WriteRune(r)
	}
	n := strings.Trim(b.String(), "-.")
	if len(n) > maxNameLen {
		n = strings.TrimRight(n[:maxNameLen], "-.")
	}
	if n == "" {
		n = "config"
	}
	return n
}

// Ranked prefixes name with its 1-based rank, zero-padded to the width of
// total, keeping the result within the tunnel name limit by dropping the
// start of name ("34.146.10-8854", 1 of 10 -> "01-146.10-8854").
func Ranked(rank, total int, name string) string {
	w := len(strconv.Itoa(max(total, 1)))
	p := fmt.Sprintf("%0*d-", w, rank)
	if room := maxNameLen - len(p); len(name) > room {
		name = strings.TrimLeft(name[len(name)-room:], "-.")
	}
	return p + name
}

func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// layout assigns unique file paths. Names are unique across folders (they
// become tunnel names on one device) and case-insensitively (Windows).
func layout(es []Entry) []string {
	used := map[string]bool{}
	files := make([]string, len(es))
	for i, e := range es {
		base := e.Name
		if base == "" {
			base = "config"
		}
		name := base
		for n := 2; used[strings.ToLower(name)]; n++ {
			tag := "_" + strconv.Itoa(n)
			name = base
			if len(name)+len(tag) > maxNameLen {
				name = name[len(name)+len(tag)-maxNameLen:]
			}
			name += tag
		}
		used[strings.ToLower(name)] = true
		files[i] = name + ".conf"
		if e.Dir != "" {
			files[i] = e.Dir + "/" + files[i]
		}
	}
	return files
}

func index(es []Entry, files []string) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"file", "endpoint", "info"})
	for i, e := range es {
		_ = w.Write([]string{files[i], e.Endpoint, e.Info})
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// Write writes the entries and the index CSV as a ZIP archive into w and
// returns the number of configs written.
func Write(w io.Writer, es []Entry, now time.Time) (int, error) {
	zw := zip.NewWriter(w)
	files := layout(es)
	for i, e := range es {
		if err := writeEntry(zw, files[i], []byte(e.Conf), now); err != nil {
			return 0, err
		}
	}
	idx, err := index(es, files)
	if err != nil {
		return 0, err
	}
	if err := writeEntry(zw, IndexFile, idx, now); err != nil {
		return 0, err
	}
	return len(es), zw.Close()
}

// WriteDir writes the entries and the index CSV into the folder dir,
// creating it, and returns the relative file paths. Configs contain private
// keys, so folders are 0700 and files 0600.
func WriteDir(dir string, es []Entry) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files := layout(es)
	for i, e := range es {
		p := filepath.Join(dir, filepath.FromSlash(files[i]))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(e.Conf), 0o600); err != nil {
			return nil, err
		}
	}
	idx, err := index(es, files)
	if err != nil {
		return nil, err
	}
	return files, os.WriteFile(filepath.Join(dir, IndexFile), idx, 0o600)
}

// ZTEntries renders a config for every Zero Trust candidate, split into the
// endpoints that answered the scan and the silent ones.
func ZTEntries(d *warp.Device, base config.Options, cands []endpoints.Candidate) ([]Entry, error) {
	es := make([]Entry, 0, len(cands))
	for _, c := range cands {
		opts := base
		opts.Endpoint, opts.Port = c.Host, c.Port
		conf, err := config.Render(d, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", hostPort(c.Host, c.Port), err)
		}
		dir := DirSilent
		if c.Passed {
			dir = DirPassed
		}
		info := dir
		if c.Verified {
			info += " verified"
		}
		es = append(es, Entry{Dir: dir, Name: TunnelName(c.Host, c.Port), Endpoint: hostPort(c.Host, c.Port), Info: info, Conf: conf})
	}
	return es, nil
}

// WriteZip writes a ZIP with a config for every Zero Trust candidate.
func WriteZip(w io.Writer, d *warp.Device, base config.Options, cands []endpoints.Candidate, now time.Time) (int, error) {
	es, err := ZTEntries(d, base, cands)
	if err != nil {
		return 0, err
	}
	return Write(w, es, now)
}

// WarpEntries renders the endpoint returned at registration first, then
// every catalogue host on every port.
func WarpEntries(d *warp.Device, base config.Options, hosts []string, ports []int) ([]Entry, error) {
	opts := base
	opts.Endpoint, opts.Port = "", 0
	conf, err := config.Render(d, opts)
	if err != nil {
		return nil, err
	}
	es := make([]Entry, 0, 1+len(hosts)*len(ports))
	es = append(es, Entry{Name: RegisteredTun, Endpoint: d.Endpoint, Info: RegisteredTun, Conf: conf})
	for _, h := range hosts {
		for _, p := range ports {
			opts.Endpoint, opts.Port = h, p
			conf, err := config.Render(d, opts)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", hostPort(h, p), err)
			}
			es = append(es, Entry{Dir: DirEndpoints, Name: TunnelName(h, p), Endpoint: hostPort(h, p), Info: DirEndpoints, Conf: conf})
		}
	}
	return es, nil
}

// ProtonEntries renders a config for every server, one folder per exit
// country. Servers that cannot be rendered (e.g. a broken key in the server
// list) are skipped and counted; it fails only when nothing renders.
func ProtonEntries(a *proton.Account, servers []proton.Server, o proton.Options) (es []Entry, skipped int, err error) {
	port := o.Port
	if port == 0 {
		port = proton.DefaultPort
	}
	var first error
	for _, s := range servers {
		conf, err := proton.Render(a, s, o)
		if err != nil {
			skipped++
			if first == nil {
				first = fmt.Errorf("%s: %w", s.Name, err)
			}
			continue
		}
		dir := SafeName(s.ExitCountry)
		if s.ExitCountry == "" {
			dir = "other"
		}
		info := strings.TrimSpace(s.Name + " " + s.City)
		es = append(es, Entry{Dir: dir, Name: SafeName(s.Name), Endpoint: hostPort(s.EntryIP, port), Info: info, Conf: conf})
	}
	if len(es) == 0 {
		if first == nil {
			first = errors.New("no Proton servers")
		}
		return nil, skipped, first
	}
	return es, skipped, nil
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
