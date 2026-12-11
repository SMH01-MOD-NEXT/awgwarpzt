package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// runCheck implements "awgwarpzt check [flags] file.conf": it brings the
// config up in user space and tests handshake, ping, HTTP response, exit IP
// and Ookla speed through it.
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
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), i18n.T("check_usage"))
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	tgt, err := netip.ParseAddr(*target)
	if err != nil || *count < 0 || *timeout <= 0 || *hsTimeout <= 0 || *duration <= 0 {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), i18n.T("check_err_flags"))
		return 2
	}
	o := d
	o.Target, o.Count, o.URL, o.Timeout, o.HandshakeTimeout = tgt.Unmap(), *count, *url, *timeout, *hsTimeout
	o.Speed = !*noSpeed
	o.SpeedOpts = check.SpeedOptions{ServerID: *server, Duration: *duration, Upload: !*noUpload}
	if check.IsTerminal(os.Stderr) {
		o.Progress = os.Stderr
	}
	return checkFile(fs.Arg(0), o)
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
