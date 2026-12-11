package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/bulk"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/profile"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
)

// batchHandshakeTimeout is the mass-check default: one handshake attempt
// (WireGuard re-initiates every 5 s) instead of the single-config 12 s, so
// dead endpoints do not dominate the run time.
const batchHandshakeTimeout = 6 * time.Second

// runCheck implements "awgwarpzt check [flags] file.conf" (one config, full
// report) and the mass check: several files / directories, or -all / -kind
// for every endpoint of the saved WARP / Zero Trust / Proton profiles.
func runCheck(args []string) int {
	for i, a := range args { // apply -lang before the usage text is built
		if (a == "-lang" || a == "--lang") && i+1 < len(args) {
			i18n.SetLang(args[i+1])
		}
	}
	d := check.DefaultOptions()
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.String("lang", "", i18n.T("check_flag_lang"))
	count := fs.Int("count", d.Count, i18n.T("check_flag_count"))
	target := fs.String("target", d.Target.String(), i18n.T("check_flag_target"))
	url := fs.String("url", d.URL, i18n.T("check_flag_url"))
	timeout := fs.Duration("timeout", d.Timeout, i18n.T("check_flag_timeout"))
	hsTimeout := fs.Duration("handshake-timeout", d.HandshakeTimeout, i18n.T("check_flag_hs_timeout"))
	noSpeed := fs.Bool("no-speed", false, i18n.T("check_flag_no_speed"))
	noUpload := fs.Bool("no-upload", false, i18n.T("check_flag_no_upload"))
	server := fs.String("server", "", i18n.T("check_flag_server"))
	duration := fs.Duration("duration", d.SpeedOpts.Duration, i18n.T("check_flag_duration"))
	// Mass check.
	all := fs.Bool("all", false, i18n.T("batch_flag_all"))
	kind := fs.String("kind", "", i18n.T("batch_flag_kind"))
	prof := fs.String("profile", "", i18n.T("batch_flag_profile"))
	warpSet := fs.String("warp-set", bulk.SetSample, i18n.T("batch_flag_warp_set"))
	ztSet := fs.String("zt-set", bulk.SetVerified, i18n.T("batch_flag_zt_set"))
	pCountry := fs.String("proton-country", "", i18n.T("batch_flag_proton_country"))
	pPreset := fs.String("proton-preset", proton.DefaultPreset, i18n.T("batch_flag_proton_preset"))
	pPort := fs.Int("proton-port", proton.DefaultPort, i18n.T("batch_flag_proton_port"))
	format := fs.String("format", config.FormatAmneziaWG, i18n.T("batch_flag_format"))
	variant := fs.Int("variant", 2, i18n.T("batch_flag_variant"))
	jobs := fs.Int("j", 8, i18n.T("batch_flag_jobs"))
	retry := fs.Int("retry", 1, i18n.T("batch_flag_retry"))
	quick := fs.Bool("quick", false, i18n.T("batch_flag_quick"))
	speedTop := fs.Int("speed-top", 0, i18n.T("batch_flag_speed_top"))
	top := fs.Int("top", 30, i18n.T("batch_flag_top"))
	csvPath := fs.String("csv", "", i18n.T("batch_flag_csv"))
	save := fs.Int("save", 0, i18n.T("batch_flag_save"))
	saveDir := fs.String("save-dir", "", i18n.T("batch_flag_save_dir"))
	tcping := fs.Bool("tcping", false, i18n.T("batch_flag_tcping"))
	tcpPort := fs.Int("tcp-port", check.DefaultTCPPort, i18n.T("batch_flag_tcp_port"))
	tcpCount := fs.Int("tcp-count", check.DefaultTCPOptions().Count, i18n.T("batch_flag_tcp_count"))
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), i18n.T("check_usage"))
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	batch := *all || *kind != "" || fs.NArg() > 1 || *tcping
	if fs.NArg() == 1 {
		if st, err := os.Stat(fs.Arg(0)); err == nil && st.IsDir() {
			batch = true
		}
	}
	if !batch && fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	tgt, err := netip.ParseAddr(*target)
	if err != nil || *count < 0 || *timeout <= 0 || *hsTimeout <= 0 || *duration <= 0 ||
		*jobs < 1 || *retry < 0 || *speedTop < 0 || *top < 0 || *tcpPort < 0 || *tcpPort > 65535 || *tcpCount < 1 {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), i18n.T("check_err_flags"))
		return 2
	}
	o := d
	o.Target, o.Count, o.URL, o.Timeout, o.HandshakeTimeout = tgt.Unmap(), *count, *url, *timeout, *hsTimeout
	o.Speed = !*noSpeed
	o.SpeedOpts = check.SpeedOptions{ServerID: *server, Duration: *duration, Upload: !*noUpload}
	if !batch {
		if check.IsTerminal(os.Stderr) {
			o.Progress = os.Stderr
		}
		return checkFile(fs.Arg(0), o)
	}
	hsSet, jSet, timeoutSet := false, false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "handshake-timeout":
			hsSet = true
		case "j":
			jSet = true
		case "timeout":
			timeoutSet = true
		}
	})
	if !hsSet {
		o.HandshakeTimeout = batchHandshakeTimeout
	}
	bo := bulk.Options{Profile: *prof, Format: *format, Variant: *variant, WarpSet: *warpSet, ZTSet: *ztSet,
		ProtonPreset: *pPreset, ProtonPort: *pPort, ProtonCountry: *pCountry}
	if *kind != "" {
		for _, k := range strings.Split(*kind, ",") {
			if k = strings.TrimSpace(strings.ToLower(k)); k != "" {
				bo.Kinds = append(bo.Kinds, k)
			}
		}
	}
	if *tcping {
		to := check.DefaultTCPOptions()
		to.Port, to.Count = *tcpPort, *tcpCount
		if jSet {
			to.Jobs = *jobs
		}
		if timeoutSet {
			to.Timeout = *timeout
		}
		tro := bulk.TCPRunOptions{TCPOptions: to, Top: *top, CSV: *csvPath, Out: os.Stdout, Save: *save, SaveDir: *saveDir}
		if check.IsTerminal(os.Stderr) {
			tro.Status = os.Stderr
		}
		return checkBatch(fs.Args(), *all || *kind != "", bo, func(ctx context.Context, items []check.Item) bool {
			n := check.TCPCounts(bulk.RunTCP(ctx, items, tro))
			return n[check.TCPOpen]+n[check.TCPRefused] > 0
		})
	}
	ro := bulk.RunOptions{
		BatchOptions: check.BatchOptions{Check: o, Jobs: *jobs, Retry: *retry, HTTP: !*quick},
		SpeedTop:     *speedTop, Top: *top, CSV: *csvPath, Out: os.Stdout,
		Save: *save, SaveDir: *saveDir,
	}
	if check.IsTerminal(os.Stderr) {
		ro.Status = os.Stderr
	}
	return checkBatch(fs.Args(), *all || *kind != "", bo, func(ctx context.Context, items []check.Item) bool {
		n := check.BatchCounts(bulk.Run(ctx, items, ro))
		return n[check.StatusOK]+n[check.StatusPartial] > 0
	})
}

// checkBatch collects the items from files and profiles and hands them to
// run (the full tunnel check or TCPing); run reports whether anything works.
func checkBatch(paths []string, useProfiles bool, bo bulk.Options, run func(context.Context, []check.Item) bool) int {
	if err := bo.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var items []check.Item
	var skipped []string
	if len(paths) > 0 {
		it, sk, err := bulk.FromPaths(paths)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
			return 1
		}
		items, skipped = append(items, it...), append(skipped, sk...)
	}
	if useProfiles {
		ps, err := profile.Load()
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
			return 1
		}
		if bo.Profile != "" && !hasProfile(ps, bo.Profile) {
			fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), fmt.Sprintf(i18n.T("test_profile_not_found"), bo.Profile))
			return 2
		}
		res, err := bulk.FromProfiles(ps, bo, time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
			return 2
		}
		bulk.PrintProton(os.Stdout, res.Proton)
		items, skipped = append(items, res.Items...), append(skipped, res.Skipped...)
	}
	if len(skipped) > 0 {
		fmt.Printf(i18n.T("batch_skipped_masque")+"\n", strings.Join(skipped, ", "))
	}
	if len(items) == 0 {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), i18n.T("batch_no_items"))
		return 1
	}
	if run(ctx, items) {
		return 0
	}
	return 1
}

func hasProfile(ps []*profile.Profile, name string) bool {
	for _, p := range ps {
		if p.Name == name {
			return true
		}
	}
	return false
}

func checkFile(path string, o check.Options) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		return 1
	}
	if check.IsMasque(data) {
		fmt.Fprintln(os.Stderr, i18n.T("check_masque_unsupported"))
		return 2
	}
	c, err := check.ParseConf(bytes.NewReader(data))
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	fmt.Printf(i18n.T("check_start")+"\n", path)
	rep, err := check.Run(ctx, c, o, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		return 1
	}
	elapsed := time.Since(start).Round(100 * time.Millisecond)
	if rep.OK() {
		fmt.Printf(i18n.T("check_summary_ok")+"\n", elapsed)
		return 0
	}
	fmt.Printf(i18n.T("check_summary_fail")+"\n", rep.Failed, elapsed)
	return 1
}
