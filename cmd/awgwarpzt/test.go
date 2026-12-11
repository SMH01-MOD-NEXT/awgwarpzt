package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/awg"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/dns"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/export"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/profile"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/tui"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/wgtest"
)

// target is an endpoint to test, kept split for config rendering.
type target struct {
	host string
	port int
}

func (t target) String() string { return t.host + ":" + strconv.Itoa(t.port) }

// parseTargets accepts host or host:port entries; a missing port means 2408.
func parseTargets(items []string) ([]target, error) {
	var out []target
	seen := map[string]bool{}
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		host, port, err := tui.SplitEndpoint(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
		if host, err = endpoints.NormalizeHost(host); err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
		if port == 0 {
			port = 2408
		}
		t := target{host, port}
		if !seen[t.String()] {
			seen[t.String()] = true
			out = append(out, t)
		}
	}
	return out, nil
}

func loadTargets(list, file, set string) ([]target, error) {
	switch {
	case list != "":
		return parseTargets(strings.Split(list, ","))
	case file != "":
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		var lines []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines = append(lines, strings.Split(sc.Text(), ",")[0])
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
		return parseTargets(lines)
	case set == "verified" || set == "all" || set == "passed":
		cands := endpoints.ZTVerified()
		if set != "verified" {
			cands = endpoints.ZTCandidates(set == "passed")
		}
		var out []target
		for _, c := range cands {
			out = append(out, target{c.Host, c.Port})
		}
		return out, nil
	default:
		return nil, fmt.Errorf(i18n.T("test_bad_set"), set)
	}
}

func pickProfile(name string) (*profile.Profile, error) {
	profiles, err := profile.Load()
	if err != nil {
		return nil, err
	}
	for _, p := range profiles {
		if p.Kind() == profile.KindZT && (name == "" || p.Name == name) {
			return p, nil
		}
	}
	if name == "" {
		return nil, errors.New(i18n.T("test_no_profile"))
	}
	return nil, fmt.Errorf(i18n.T("test_profile_not_found"), name)
}

func statusName(s wgtest.Status) string {
	return [...]string{"skipped", "error", "no_handshake", "no_ping", "ok"}[s]
}

func ms(d time.Duration) int64 { return d.Milliseconds() }

// runTest implements "awgwarpzt test": a full tunnel check (handshake + ICMP
// ping through the encrypted tunnel) for many endpoints at once.
func runTest(args []string) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	lang := fs.String("lang", "", "UI language (en, ru)")
	name := fs.String("profile", "", "profile name (default: first saved profile)")
	set := fs.String("set", "verified", "built-in endpoint set: verified, passed or all")
	list := fs.String("endpoints", "", "comma-separated host[:port] list instead of -set")
	file := fs.String("file", "", "file with one host[:port] per line instead of -set")
	pingTarget := fs.String("target", "1.1.1.1", "IPv4 address pinged through the tunnel")
	count := fs.Int("count", 3, "pings per endpoint")
	timeout := fs.Duration("timeout", 2*time.Second, "wait for each handshake/ping reply")
	jobs := fs.Int("j", 16, "endpoints tested in parallel")
	retry := fs.Int("retry", 2, "extra passes over endpoints without ping replies")
	variant := fs.Int("variant", 2, "AmneziaWG masking before the handshake: 0 none, 1 QUIC preset, 2 fresh QUIC, 3 SIP")
	top := fs.Int("top", 40, "working endpoints to print (0 = all)")
	csvPath := fs.String("csv", "", "write all results to this CSV file")
	zipPath := fs.String("zip", "", "write configs of working endpoints to this ZIP file")
	format := fs.String("format", config.FormatAmneziaWG, "config format for -zip: amneziawg, wiresock, wireguard")
	dnsID := fs.String("dns", dns.Default, "DNS preset id for -zip configs")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *lang != "" {
		i18n.SetLang(*lang)
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		return 1
	}

	p, err := pickProfile(*name)
	if err != nil {
		return fail(err)
	}
	keys, err := wgtest.ParseKeys(p.Device.PrivateKey, p.Device.PublicKey)
	if err != nil {
		return fail(err)
	}
	src, err := netip.ParseAddr(p.Device.AddressV4)
	if err != nil || !src.Is4() {
		return fail(fmt.Errorf("address_v4 %q", p.Device.AddressV4))
	}
	dst, err := netip.ParseAddr(*pingTarget)
	if err != nil || !dst.Is4() {
		return fail(fmt.Errorf(i18n.T("test_bad_target"), *pingTarget))
	}
	targets, err := loadTargets(*list, *file, *set)
	if err != nil {
		return fail(err)
	}
	if len(targets) == 0 {
		return fail(errors.New(i18n.T("test_no_endpoints")))
	}
	mask, err := awg.MaskPackets(*variant)
	if err != nil {
		return fail(err)
	}
	jc, jmin, jmax := awg.JunkParams()
	if *variant == 0 {
		jc = 0
	}
	opts := wgtest.Options{
		Source: src, Target: dst, Count: *count, Timeout: *timeout, Tries: 2,
		Mask: mask, Junk: wgtest.Junk{Count: jc, Min: jmin, Max: jmax},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	eps := make([]string, len(targets))
	for i, t := range targets {
		eps[i] = t.String()
	}
	fmt.Printf(i18n.T("test_start")+"\n", len(eps), p.Name, *count, dst)
	results := make([]wgtest.Result, len(eps))
	pending := make([]int, len(eps))
	for i := range pending {
		pending[i] = i
	}
	for pass := 0; pass <= *retry && len(pending) > 0 && ctx.Err() == nil; pass++ {
		if pass > 0 {
			fmt.Printf(i18n.T("test_retry")+"\n", len(pending))
		}
		batch := make([]string, len(pending))
		for i, idx := range pending {
			batch[i] = eps[idx]
		}
		ok := 0
		got := wgtest.Run(ctx, keys, batch, opts, *jobs, func(done int, r wgtest.Result) {
			if r.Status == wgtest.StatusOK {
				ok++
			}
			fmt.Fprintf(os.Stderr, "\r"+i18n.T("test_progress"), done, len(batch), ok)
		})
		fmt.Fprintln(os.Stderr)
		var next []int
		for i, idx := range pending {
			if got[i].Better(results[idx]) || results[idx].Endpoint == "" {
				results[idx] = got[i]
			}
			if results[idx].Status != wgtest.StatusOK {
				next = append(next, idx)
			}
		}
		pending = next
	}

	order := make([]int, len(results))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		ra, rb := results[order[a]], results[order[b]]
		if ra.Status != rb.Status {
			return ra.Status > rb.Status
		}
		if ra.Loss() != rb.Loss() {
			return ra.Loss() < rb.Loss()
		}
		return ra.AvgRTT < rb.AvgRTT
	})

	counts := map[wgtest.Status]int{}
	for _, r := range results {
		counts[r.Status]++
	}
	if counts[wgtest.StatusOK] > 0 {
		fmt.Println()
		fmt.Println(i18n.T("test_table_header"))
		shown := 0
		for _, i := range order {
			r := results[i]
			if r.Status != wgtest.StatusOK || (*top > 0 && shown >= *top) {
				break
			}
			shown++
			fmt.Printf("%4d  %-24s %7dms %7dms %5.0f%%\n", shown, r.Endpoint, ms(r.Handshake), ms(r.AvgRTT), r.Loss())
		}
		if rest := counts[wgtest.StatusOK] - shown; rest > 0 {
			fmt.Printf(i18n.T("test_more")+"\n", rest)
		}
	}
	fmt.Println()
	fmt.Printf(i18n.T("test_summary")+"\n", counts[wgtest.StatusOK], counts[wgtest.StatusNoPing],
		counts[wgtest.StatusNoHandshake]+counts[wgtest.StatusError], len(results))
	if counts[wgtest.StatusSkipped] > 0 {
		fmt.Printf(i18n.T("test_interrupted")+"\n", counts[wgtest.StatusSkipped])
	}
	if counts[wgtest.StatusOK] == 0 && counts[wgtest.StatusNoPing] > 0 {
		fmt.Println(i18n.T("test_hint_no_ping"))
	}

	if *csvPath != "" {
		if err := writeResultsCSV(*csvPath, results, order); err != nil {
			return fail(err)
		}
		fmt.Printf(i18n.T("test_csv_written")+"\n", *csvPath)
	}
	if *zipPath != "" {
		preset, ok := dns.Find(*dnsID)
		if !ok {
			return fail(fmt.Errorf(i18n.T("test_bad_dns"), *dnsID))
		}
		var cands []endpoints.Candidate
		for _, i := range order {
			if results[i].Status == wgtest.StatusOK {
				cands = append(cands, endpoints.Candidate{Host: targets[i].host, Port: targets[i].port, Passed: true})
			}
		}
		v := *variant
		if v < 1 || v > 3 {
			v = 2
		}
		n, err := writeZip(*zipPath, p, config.Options{Format: *format, Variant: v, DNS: preset.Servers}, cands)
		if err != nil {
			return fail(err)
		}
		fmt.Printf(i18n.T("export_written")+"\n", n, *zipPath)
	}
	return 0
}

func writeResultsCSV(path string, results []wgtest.Result, order []int) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"endpoint", "status", "handshake_ms", "sent", "received", "loss_percent", "avg_ms", "min_ms", "error"})
	for _, i := range order {
		r := results[i]
		errText := ""
		if r.Err != nil {
			errText = r.Err.Error()
		}
		_ = w.Write([]string{
			r.Endpoint, statusName(r.Status), strconv.FormatInt(ms(r.Handshake), 10),
			strconv.Itoa(r.Sent), strconv.Itoa(r.Received), strconv.FormatFloat(r.Loss(), 'f', 0, 64),
			strconv.FormatInt(ms(r.AvgRTT), 10), strconv.FormatInt(ms(r.MinRTT), 10), errText,
		})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeZip(path string, p *profile.Profile, opts config.Options, cands []endpoints.Candidate) (int, error) {
	// 0600: every config inside contains the WireGuard private key.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := export.WriteZip(f, p.Device, opts, cands, time.Now())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return n, err
}
