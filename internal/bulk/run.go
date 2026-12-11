package bulk

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/export"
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
	Save     int       // save the N best working configs, 0 = none
	SaveDir  string    // folder for Save; empty means DefaultSaveDir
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
	if o.Save > 0 {
		var best []check.Item
		var infos []string
		for _, r := range rs {
			if r.Status >= check.StatusPartial {
				best = append(best, r.Item)
				infos = append(infos, batchInfo(r))
			}
		}
		saveBest(o.Out, o.SaveDir, o.Save, best, infos)
	}
	return rs
}

// TCPRunOptions controls RunTCP.
type TCPRunOptions struct {
	check.TCPOptions
	Top     int       // table rows, 0 = all
	CSV     string    // optional CSV path with every result
	Out     io.Writer // table and summary
	Status  io.Writer // live progress line (a terminal), nil = none
	Save    int       // save the configs of the N best open addresses, 0 = none
	SaveDir string    // folder for Save; empty means DefaultSaveDir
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
	if o.Save > 0 {
		var best []check.Item
		var infos []string
		for _, r := range rs {
			if r.Status() == check.TCPOpen {
				best = append(best, r.Item)
				infos = append(infos, "tcp open "+r.Avg.Round(time.Millisecond).String())
			}
		}
		saveBest(o.Out, o.SaveDir, o.Save, best, infos)
	}
	return rs
}

// DefaultSaveDir is the folder for the best configs of a check started at now.
func DefaultSaveDir(now time.Time) string {
	return "awgwarpzt-best-" + now.Format("20060102-150405")
}

// batchInfo is the index line of a saved item: status, ping and speed.
func batchInfo(r check.BatchResult) string {
	info := r.Status.String()
	if r.Ping != nil && r.Ping.Received > 0 {
		info += " ping " + r.Ping.Avg.Round(time.Millisecond).String()
	}
	if r.Speed != nil && r.Speed.Download >= 0 {
		info += fmt.Sprintf(" down %.1f Mbit/s", r.Speed.Download)
		if r.Speed.Upload >= 0 {
			info += fmt.Sprintf(" up %.1f Mbit/s", r.Speed.Upload)
		}
	}
	return info
}

// BestEntries turns the first n items (sorted best first) into files named
// by rank, so the folder lists them in the order of the table.
func BestEntries(items []check.Item, infos []string, n int) []export.Entry {
	var es []export.Entry
	for i, it := range items {
		if len(es) == n {
			break
		}
		if it.Text == "" {
			continue
		}
		ep := ""
		if it.Conf != nil {
			ep = it.Conf.Endpoint
		}
		es = append(es, export.Entry{Name: it.File, Endpoint: ep, Info: it.Name + "; " + infos[i], Conf: it.Text})
	}
	for i := range es {
		es[i].Name = export.Ranked(i+1, len(es), es[i].Name)
	}
	return es
}

// saveBest writes the n best items into dir and reports the result.
func saveBest(out io.Writer, dir string, n int, items []check.Item, infos []string) {
	es := BestEntries(items, infos, n)
	if len(es) == 0 {
		fmt.Fprintln(out, i18n.T("batch_save_none"))
		return
	}
	if dir == "" {
		dir = DefaultSaveDir(time.Now())
	}
	if _, err := export.WriteDir(dir, es); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
		return
	}
	fmt.Fprintf(out, i18n.T("batch_saved")+"\n", len(es), dir, export.IndexFile)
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
