package check

import (
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// DefaultTCPPort is the TCPing port: WireGuard endpoints listen on UDP, but
// Cloudflare and Proton servers answer TCP 443, so a reply there shows that
// the address is routable from this network.
const DefaultTCPPort = 443

// TCPOptions controls RunTCPing.
type TCPOptions struct {
	Port     int           // TCP port; 0 = the port number of the endpoint
	Count    int           // connection attempts per address
	Timeout  time.Duration // per attempt
	Interval time.Duration // pause between attempts to one address
	Jobs     int           // addresses probed in parallel
	// Progress, if set, is called after every probed address. It is never
	// called concurrently.
	Progress func(done, total, reachable int)
}

// DefaultTCPOptions returns the TCPing defaults.
func DefaultTCPOptions() TCPOptions {
	return TCPOptions{Port: DefaultTCPPort, Count: 3, Timeout: 2 * time.Second, Interval: 200 * time.Millisecond, Jobs: 64}
}

// TCPStats is the outcome of probing one address. A completed handshake
// (Open) and a reset (Refused, the port is closed) both prove that packets
// reach the host and come back; only timeouts and ICMP errors count as lost.
type TCPStats struct {
	Sent, Open, Refused int
	Min, Avg, Max       time.Duration
	LastErr             error // last attempt that got no reply
}

// Replies counts the attempts the host answered.
func (s TCPStats) Replies() int { return s.Open + s.Refused }

// Loss is the share of attempts without a reply, in percent.
func (s TCPStats) Loss() float64 {
	if s.Sent == 0 {
		return 100
	}
	return 100 * float64(s.Sent-s.Replies()) / float64(s.Sent)
}

// isRefused reports a TCP reset (ECONNREFUSED, WSAECONNREFUSED on Windows).
func isRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var en syscall.Errno
	return errors.As(err, &en) && uintptr(en) == 10061
}

// tcpAttempt opens one TCP connection. It returns the time to the SYN-ACK or
// RST; err is set when nothing came back.
func tcpAttempt(ctx context.Context, addr netip.AddrPort, timeout time.Duration) (rtt time.Duration, open bool, err error) {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr.String())
	rtt = time.Since(start)
	if err == nil {
		c.Close()
		return rtt, true, nil
	}
	if isRefused(err) {
		return rtt, false, nil
	}
	return 0, false, err
}

// TCPing connects to addr count times. No tunnel is involved: it shows
// whether the address itself is reachable (not blocked by IP or routing).
// It cannot see protocol blocking of WireGuard / AmneziaWG over UDP.
func TCPing(ctx context.Context, addr netip.AddrPort, count int, interval, timeout time.Duration) TCPStats {
	var s TCPStats
	var sum time.Duration
	for i := 0; i < max(1, count) && ctx.Err() == nil; i++ {
		if i > 0 && interval > 0 {
			select {
			case <-ctx.Done():
				continue
			case <-time.After(interval):
			}
		}
		rtt, open, err := tcpAttempt(ctx, addr, timeout)
		if ctx.Err() != nil {
			break // interrupted: the attempt is not a loss
		}
		s.Sent++
		if err != nil {
			s.LastErr = err
			continue
		}
		if open {
			s.Open++
		} else {
			s.Refused++
		}
		sum += rtt
		if s.Min == 0 || rtt < s.Min {
			s.Min = rtt
		}
		s.Max = max(s.Max, rtt)
	}
	if n := s.Replies(); n > 0 {
		s.Avg = sum / time.Duration(n)
	}
	return s
}

// TCPStatus is the outcome of a TCPing item, ordered from worst to best.
type TCPStatus int

// TCPing outcomes.
const (
	TCPSkipped TCPStatus = iota // not probed (interrupted)
	TCPError                    // config or DNS error
	TCPTimeout                  // no reply at all
	TCPRefused                  // RST only: the address is reachable, the port is closed
	TCPOpen                     // the port accepted a connection
)

// TCPStatusNames are stable identifiers (CSV, i18n keys "tcp_status_*").
var TCPStatusNames = [...]string{"skipped", "error", "timeout", "rst", "open"}

func (s TCPStatus) String() string { return TCPStatusNames[s] }

// TCPResult is the outcome of one item.
type TCPResult struct {
	Item
	Target netip.AddrPort // the probed address
	TCPStats
	Err error // config or DNS error (TCPError)
}

// Status classifies the result.
func (r TCPResult) Status() TCPStatus {
	switch {
	case r.Err != nil:
		return TCPError
	case r.Sent == 0:
		return TCPSkipped
	case r.Open > 0:
		return TCPOpen
	case r.Refused > 0:
		return TCPRefused
	}
	return TCPTimeout
}

// SortTCPResults orders results best first: status, loss, average time.
func SortTCPResults(rs []TCPResult) {
	slices.SortStableFunc(rs, func(a, b TCPResult) int {
		if c := cmp.Compare(b.Status(), a.Status()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Loss(), b.Loss()); c != 0 {
			return c
		}
		return cmp.Compare(a.Avg, b.Avg)
	})
}

// RunTCPing probes the endpoint address of every item, Jobs addresses at a
// time. Items that share an address (WARP hosts with several ports and a fixed
// TCP port, the same Proton server in two files) are probed once. Hostnames
// are resolved once each. The results keep the input order.
func RunTCPing(ctx context.Context, items []Item, o TCPOptions) []TCPResult {
	out := make([]TCPResult, len(items))
	byTarget := map[netip.AddrPort][]int{}
	var targets []netip.AddrPort
	resolved := map[string]netip.AddrPort{}
	failed := map[string]error{}
	for i, it := range items {
		out[i].Item = it
		if it.Err != nil {
			out[i].Err = it.Err
			continue
		}
		ep, ok := resolved[it.Conf.Endpoint]
		if !ok {
			if err, bad := failed[it.Conf.Endpoint]; bad {
				out[i].Err = err
				continue
			}
			var err error
			if ep, err = ResolveEndpoint(ctx, it.Conf.Endpoint); err != nil {
				if ctx.Err() != nil {
					return out
				}
				failed[it.Conf.Endpoint] = err
				out[i].Err = err
				continue
			}
			resolved[it.Conf.Endpoint] = ep
		}
		if o.Port > 0 {
			ep = netip.AddrPortFrom(ep.Addr(), uint16(o.Port))
		}
		out[i].Target = ep
		if _, seen := byTarget[ep]; !seen {
			targets = append(targets, ep)
		}
		byTarget[ep] = append(byTarget[ep], i)
	}
	feed := make(chan netip.AddrPort)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, reachable := 0, 0
	for w := 0; w < max(1, min(o.Jobs, len(targets))); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range feed {
				st := TCPing(ctx, t, o.Count, o.Interval, o.Timeout)
				mu.Lock()
				for _, i := range byTarget[t] {
					out[i].TCPStats = st
				}
				done++
				if st.Replies() > 0 {
					reachable++
				}
				if o.Progress != nil {
					o.Progress(done, len(targets), reachable)
				}
				mu.Unlock()
			}
		}()
	}
loop:
	for _, t := range targets {
		select {
		case feed <- t:
		case <-ctx.Done():
			break loop
		}
	}
	close(feed)
	wg.Wait()
	return out
}

// TCPCounts counts results per status.
func TCPCounts(rs []TCPResult) [len(TCPStatusNames)]int {
	var n [len(TCPStatusNames)]int
	for _, r := range rs {
		n[r.Status()]++
	}
	return n
}

const tcpRowFormat = "%4s  %-6s  %-34s  %-21s  %-7s  %6s  %6s  %6s  %5s\n"

// PrintTCPing writes the results (in the given order) as a table, at most top
// rows (0 = all), the first errors and the summary.
func PrintTCPing(w io.Writer, rs []TCPResult, top int, elapsed time.Duration) {
	fmt.Fprintf(w, tcpRowFormat, "#", i18n.T("batch_col_group"), i18n.T("batch_col_name"), i18n.T("tcp_col_target"),
		i18n.T("tcp_col_reply"), i18n.T("tcp_col_min"), i18n.T("tcp_col_avg"), i18n.T("tcp_col_max"), i18n.T("batch_col_loss"))
	shown, listed := 0, 0
	for _, r := range rs {
		st := r.Status()
		if st <= TCPError {
			continue
		}
		listed++
		if top > 0 && shown >= top {
			continue
		}
		shown++
		target := "-"
		if r.Target.IsValid() {
			target = r.Target.String()
		}
		fmt.Fprintf(w, tcpRowFormat, strconv.Itoa(shown), r.Group, cut(r.Name, 34), target,
			i18n.T("tcp_status_"+st.String()), msCell(r.Min), msCell(r.Avg), msCell(r.Max), fmt.Sprintf("%.0f%%", r.Loss()))
	}
	if listed > shown {
		fmt.Fprintf(w, i18n.T("tcp_more")+"\n", listed-shown)
	}
	errs := 0
	for _, r := range rs {
		if r.Status() == TCPError && errs < 5 {
			fmt.Fprintf(w, i18n.T("batch_error_item")+"\n", r.Group, r.Name, r.Err)
			errs++
		}
	}
	addrs := map[netip.AddrPort]bool{}
	for _, r := range rs {
		if r.Target.IsValid() {
			addrs[r.Target] = true
		}
	}
	n := TCPCounts(rs)
	fmt.Fprintf(w, i18n.T("tcp_summary")+"\n", n[TCPOpen], n[TCPRefused], n[TCPTimeout], n[TCPError], n[TCPSkipped],
		len(rs), len(addrs), elapsed.Round(100*time.Millisecond))
}

// WriteTCPCSV writes every result, one row each.
func WriteTCPCSV(w io.Writer, rs []TCPResult) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"group", "name", "endpoint", "tcp_target", "status", "sent", "open", "refused",
		"loss_pct", "min_ms", "avg_ms", "max_ms", "error"})
	for _, r := range rs {
		row := make([]string, 13)
		row[0], row[1], row[4] = r.Group, r.Name, r.Status().String()
		if r.Conf != nil {
			row[2] = r.Conf.Endpoint
		}
		if r.Target.IsValid() {
			row[3] = r.Target.String()
		}
		row[5], row[6], row[7] = strconv.Itoa(r.Sent), strconv.Itoa(r.Open), strconv.Itoa(r.Refused)
		if r.Sent > 0 {
			row[8] = fmt.Sprintf("%.0f", r.Loss())
		}
		row[9], row[10], row[11] = msCell(r.Min), msCell(r.Avg), msCell(r.Max)
		switch {
		case r.Err != nil:
			row[12] = r.Err.Error()
		case r.Replies() == 0 && r.LastErr != nil:
			row[12] = r.LastErr.Error()
		}
		_ = cw.Write(row)
	}
	cw.Flush()
	return cw.Error()
}
