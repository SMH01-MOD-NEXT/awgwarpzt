package check

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// Item is one config of a mass check.
type Item struct {
	Group string // service or source: warp, zt, proton, file
	Name  string // profile + endpoint, Proton server or file name
	Conf  *Conf
	Err   error  // the config could not be built; reported as StatusError
	Text  string // the config file contents, for saving the best items
	File  string // short tunnel name for the saved file (export.SafeName)
}

// Status is the outcome of a mass check item, ordered from worst to best.
type Status int

// Mass check outcomes.
const (
	StatusSkipped     Status = iota // not checked (interrupted)
	StatusError                     // config or tunnel error
	StatusNoHandshake               // the peer never answered
	StatusNoPing                    // handshake OK, no ICMP replies
	StatusPartial                   // ping OK, HTTP or exit IP failed
	StatusOK                        // every requested check passed
)

// StatusNames are stable identifiers (CSV, i18n keys "batch_status_*").
var StatusNames = [...]string{"skipped", "error", "no_handshake", "no_ping", "partial", "ok"}

func (s Status) String() string { return StatusNames[s] }

// BatchOptions controls RunBatch.
type BatchOptions struct {
	Check Options // per-item limits; Speed and Progress are ignored
	Jobs  int     // tunnels checked in parallel
	Retry int     // extra passes over items without ping replies
	HTTP  bool    // also check the HTTP response and the exit IP
	// Progress, if set, is called after every finished item. It is never
	// called concurrently.
	Progress func(pass, done, total, ok int)
}

// BatchResult is the outcome of one item.
type BatchResult struct {
	Item
	Report
	Status   Status
	Err      error // tunnel or config error (StatusError)
	SpeedErr error // set by MeasureSpeed
}

// better reports whether r is a better outcome than o.
func (r BatchResult) better(o BatchResult) bool {
	if r.Status != o.Status {
		return r.Status > o.Status
	}
	return compareResults(r, o) < 0
}

func pingStats(r BatchResult) (loss float64, avg int64) {
	if r.Ping == nil || r.Ping.Received == 0 {
		return 100, 1 << 62
	}
	return r.Ping.Loss(), int64(r.Ping.Avg)
}

func compareResults(a, b BatchResult) int {
	if c := cmp.Compare(b.Status, a.Status); c != 0 {
		return c
	}
	la, aa := pingStats(a)
	lb, ab := pingStats(b)
	if c := cmp.Compare(la, lb); c != 0 {
		return c
	}
	if c := cmp.Compare(aa, ab); c != 0 {
		return c
	}
	return cmp.Compare(a.Handshake, b.Handshake)
}

// SortResults orders results best first: status, ping loss, ping average,
// handshake time.
func SortResults(rs []BatchResult) {
	slices.SortStableFunc(rs, compareResults)
}

// probe runs the quick checks for one item through its own tunnel.
func probe(ctx context.Context, it Item, o BatchOptions) BatchResult {
	res := BatchResult{Item: it, Status: StatusError}
	if it.Err != nil {
		res.Err = it.Err
		return res
	}
	t, err := Up(ctx, it.Conf)
	if err != nil {
		res.Err = err
		return res
	}
	defer t.Close()
	res.Endpoint = t.Endpoint
	hs, err := t.Handshake(ctx, o.Check.Target, o.Check.HandshakeTimeout)
	if err != nil {
		res.Status, res.Failed = StatusNoHandshake, 1
		if ctx.Err() != nil {
			res.Status = StatusSkipped
		}
		return res
	}
	res.Handshake, res.Status = hs, StatusOK
	if o.Check.Count > 0 {
		p, err := t.Ping(ctx, o.Check.Target, o.Check.Count, o.Check.Interval, o.Check.Timeout)
		if err == nil {
			res.Ping = &p
		}
		if err != nil || p.Received == 0 {
			res.Failed++
			res.Status = StatusNoPing
			return res // HTTP cannot work either
		}
	}
	if !o.HTTP {
		return res
	}
	client := t.HTTPClient()
	defer client.CloseIdleConnections()
	timeout := 5 * o.Check.Timeout
	// Many tunnels share the uplink, so a single slow TCP/TLS setup is
	// common: each HTTP check gets one more attempt before it counts as failed.
	var errs []error
	if o.Check.URL != "" {
		h, err := HTTPProbe(ctx, client, o.Check.URL, timeout)
		if err != nil && ctx.Err() == nil {
			h, err = HTTPProbe(ctx, client, o.Check.URL, timeout)
		}
		if err != nil {
			res.Failed++
			errs = append(errs, fmt.Errorf("http: %w", err))
		} else {
			res.HTTP = &h
		}
	}
	ex, err := Exit(ctx, client, timeout)
	if err != nil && ctx.Err() == nil {
		ex, err = Exit(ctx, client, timeout)
	}
	if err != nil {
		res.Failed++
		errs = append(errs, fmt.Errorf("exit ip: %w", err))
	} else {
		res.Exit = &ex
	}
	if res.Failed > 0 {
		res.Status = StatusPartial
		res.Err = errors.Join(errs...)
	}
	return res
}

func runPass(ctx context.Context, items []Item, idx []int, o BatchOptions, jobs, pass int, out []BatchResult) {
	feed := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, ok := 0, 0
	for w := 0; w < max(1, min(jobs, len(idx))); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range feed {
				r := probe(ctx, items[i], o)
				mu.Lock()
				if r.better(out[i]) || out[i].Status == StatusSkipped {
					out[i] = r
				}
				done++
				if out[i].Status >= StatusPartial {
					ok++
				}
				if o.Progress != nil {
					o.Progress(pass, done, len(idx), ok)
				}
				mu.Unlock()
			}
		}()
	}
loop:
	for _, i := range idx {
		select {
		case feed <- i:
		case <-ctx.Done():
			break loop
		}
	}
	close(feed)
	wg.Wait()
}

// RunBatch checks every item through its own user-space tunnel, Jobs at a
// time. Tunnels are independent (own UDP socket and netstack), so they can
// run in parallel; but WARP and Zero Trust items of one profile share a
// private key, and a server keeps only the newest session per key, so
// parallel tunnels of the same key can lose each other's replies. Items that
// did not get ping replies are therefore re-checked one at a time in the
// Retry passes. The results keep the input order.
func RunBatch(ctx context.Context, items []Item, o BatchOptions) []BatchResult {
	out := make([]BatchResult, len(items))
	idx := make([]int, len(items))
	for i, it := range items {
		out[i] = BatchResult{Item: it}
		idx[i] = i
	}
	for pass := 0; pass <= o.Retry && len(idx) > 0 && ctx.Err() == nil; pass++ {
		jobs := o.Jobs
		if pass > 0 {
			jobs = 1
		}
		runPass(ctx, items, idx, o, jobs, pass, out)
		var next []int
		for _, i := range idx {
			// Errors (bad config, unresolvable endpoint) do not change on retry.
			if s := out[i].Status; s == StatusNoHandshake || s == StatusNoPing {
				next = append(next, i)
			}
		}
		idx = next
	}
	return out
}

// MeasureSpeed brings the tunnel of r up again and runs the Ookla speedtest
// through it. Speedtests are meant to run one at a time: parallel runs share
// the uplink and would measure each other.
func MeasureSpeed(ctx context.Context, r *BatchResult, o Options) error {
	t, err := Up(ctx, r.Conf)
	if err != nil {
		r.SpeedErr = err
		return err
	}
	defer t.Close()
	if _, err := t.Handshake(ctx, o.Target, o.HandshakeTimeout); err != nil {
		r.SpeedErr = err
		return err
	}
	client := t.HTTPClient()
	defer client.CloseIdleConnections()
	sp, err := Speed(ctx, client, o.SpeedOpts)
	if sp.Download >= 0 || sp.Upload >= 0 {
		r.Speed = &sp
	}
	r.SpeedErr = err
	return err
}
