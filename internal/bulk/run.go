package bulk

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// RunOptions controls Run.
type RunOptions struct {
	check.BatchOptions
	SpeedTop int       // Ookla for the N best working items, one at a time
	Top      int       // table rows, 0 = all
	CSV      string    // optional CSV path with every result
	Out      io.Writer // table and summary
	Status   io.Writer // live progress line (a terminal), nil = none
}

// Run checks the items, measures the speed of the best ones and prints the
// table. The results are sorted best first. Ctrl+C (ctx) stops the checks
// and still prints what was measured.
func Run(ctx context.Context, items []check.Item, o RunOptions) []check.BatchResult {
	start := time.Now()
	fmt.Fprintf(o.Out, i18n.T("batch_start")+"\n", len(items), max(1, o.Jobs))
	lastPass := -1
	o.Progress = func(pass, done, total, ok int) {
		if pass != lastPass && pass > 0 {
			if o.Status != nil {
				fmt.Fprintln(o.Status)
			}
			fmt.Fprintf(o.Out, i18n.T("batch_retry")+"\n", total)
		}
		lastPass = pass
		if o.Status != nil {
			fmt.Fprintf(o.Status, "\r"+i18n.T("batch_progress"), pass+1, done, total, ok)
		}
	}
	rs := check.RunBatch(ctx, items, o.BatchOptions)
	if o.Status != nil && lastPass >= 0 {
		fmt.Fprintln(o.Status)
	}
	check.SortResults(rs)
	if o.SpeedTop > 0 && ctx.Err() == nil {
		var top []int
		for i := range rs {
			if rs[i].Status >= check.StatusPartial && len(top) < o.SpeedTop {
				top = append(top, i)
			}
		}
		so := o.Check
		so.SpeedOpts.Progress = nil
		for n, i := range top {
			if ctx.Err() != nil {
				break
			}
			fmt.Fprintf(o.Out, i18n.T("batch_speed")+"\n", n+1, len(top), rs[i].Name)
			if err := check.MeasureSpeed(ctx, &rs[i], so); err != nil && rs[i].Speed == nil {
				fmt.Fprintf(o.Out, i18n.T("batch_speed_fail")+"\n", err)
				continue
			}
			sp := rs[i].Speed
			fmt.Fprintf(o.Out, i18n.T("batch_speed_result")+"\n", sp.Download, sp.Upload, sp.Latency.Round(time.Millisecond), sp.Server)
		}
	}
	fmt.Fprintln(o.Out)
	check.PrintBatch(o.Out, rs, o.Top, time.Since(start))
	if o.CSV != "" {
		if err := writeCSV(o.CSV, func(w io.Writer) error { return check.WriteBatchCSV(w, rs) }); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		} else {
			fmt.Fprintf(o.Out, i18n.T("test_csv_written")+"\n", o.CSV)
		}
	}
	return rs
}

// TCPRunOptions controls RunTCP.
type TCPRunOptions struct {
	check.TCPOptions
	Top    int       // table rows, 0 = all
	CSV    string    // optional CSV path with every result
	Out    io.Writer // table and summary
	Status io.Writer // live progress line (a terminal), nil = none
}

// RunTCP probes the endpoint addresses of the items with TCPing (no tunnel,
// no AWG) and prints the table, best first. Ctrl+C (ctx) stops the probes
// and still prints what was measured.
func RunTCP(ctx context.Context, items []check.Item, o TCPRunOptions) []check.TCPResult {
	start := time.Now()
	port := i18n.T("tcp_port_endpoint")
	if o.Port > 0 {
		port = strconv.Itoa(o.Port)
	}
	fmt.Fprintf(o.Out, i18n.T("tcp_start")+"\n", len(items), port, max(1, o.Jobs))
	started := false
	o.Progress = func(done, total, reachable int) {
		started = true
		if o.Status != nil {
			fmt.Fprintf(o.Status, "\r"+i18n.T("tcp_progress"), done, total, reachable)
		}
	}
	rs := check.RunTCPing(ctx, items, o.TCPOptions)
	if o.Status != nil && started {
		fmt.Fprintln(o.Status)
	}
	check.SortTCPResults(rs)
	fmt.Fprintln(o.Out)
	check.PrintTCPing(o.Out, rs, o.Top, time.Since(start))
	fmt.Fprintln(o.Out, i18n.T("tcp_note"))
	if o.CSV != "" {
		if err := writeCSV(o.CSV, func(w io.Writer) error { return check.WriteTCPCSV(w, rs) }); err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		} else {
			fmt.Fprintf(o.Out, i18n.T("test_csv_written")+"\n", o.CSV)
		}
	}
	return rs
}

func writeCSV(path string, write func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// PrintProton reports where the Proton servers of a mass check came from:
// the cache age, a missing cache and expired certificates.
func PrintProton(w io.Writer, cs []ProtonCache) {
	for _, c := range cs {
		if c.Fetched.IsZero() {
			fmt.Fprintf(w, i18n.T("batch_proton_no_cache")+"\n", c.Profile)
			continue
		}
		fmt.Fprintf(w, i18n.T("batch_proton_cache")+"\n", c.Profile, c.Servers, c.Fetched.Format("2006-01-02 15:04"))
		if c.CertExpired {
			fmt.Fprintf(w, i18n.T("batch_proton_cert_expired")+"\n", c.Profile)
		}
	}
}
