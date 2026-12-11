package check

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// Options controls which checks run and their limits.
type Options struct {
	Target           netip.Addr    // ICMP ping target inside the tunnel
	Count            int           // ICMP echo requests
	Interval         time.Duration // between echo requests
	Timeout          time.Duration // per echo request; HTTP checks get 5x
	HandshakeTimeout time.Duration
	URL              string // response check URL
	Speed            bool
	SpeedOpts        SpeedOptions
	Progress         io.Writer // live speedtest rate (usually stderr); nil disables
}

// DefaultOptions returns sensible defaults for an interactive check.
func DefaultOptions() Options {
	return Options{
		Target:           netip.MustParseAddr("1.1.1.1"),
		Count:            5,
		Interval:         500 * time.Millisecond,
		Timeout:          3 * time.Second,
		HandshakeTimeout: 12 * time.Second,
		URL:              DefaultURL,
		Speed:            true,
		SpeedOpts:        SpeedOptions{Duration: 10 * time.Second, Upload: true},
	}
}

// Report collects the results; nil fields were not measured.
type Report struct {
	Endpoint  netip.AddrPort
	Handshake time.Duration // 0: no handshake
	Ping      *PingResult
	HTTP      *HTTPResult
	Exit      *ExitInfo
	Speed     *SpeedResult
	Failed    int // checks that returned an error
}

// OK reports whether the tunnel works: handshake done and no check failed.
func (r Report) OK() bool { return r.Handshake > 0 && r.Failed == 0 }

// IsMasque detects the mihomo YAML written for WARP MASQUE, which is not a
// WireGuard config and cannot be tested by this package.
func IsMasque(data []byte) bool {
	return bytes.Contains(data, []byte("type: masque")) || bytes.HasPrefix(bytes.TrimSpace(data), []byte("proxies:"))
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}

func line(w io.Writer, key string, args ...any) {
	fmt.Fprintf(w, i18n.T(key)+"\n", args...)
}

// Run brings the tunnel up, runs the checks in order and prints localized
// results to w as they complete. The returned error is set only when the
// tunnel could not be created at all.
func Run(ctx context.Context, c *Conf, o Options, w io.Writer) (Report, error) {
	var rep Report
	if len(c.Ignored) > 0 {
		line(w, "check_ignored", strings.Join(c.Ignored, ", "))
	}
	t, err := Up(ctx, c)
	if err != nil {
		return rep, err
	}
	defer t.Close()
	rep.Endpoint = t.Endpoint
	line(w, "check_endpoint", t.Endpoint)

	hs, err := t.Handshake(ctx, o.Target, o.HandshakeTimeout)
	if err != nil {
		rep.Failed++
		line(w, "check_handshake_fail", o.HandshakeTimeout)
		return rep, nil // nothing else can work without a session
	}
	rep.Handshake = hs
	line(w, "check_handshake_ok", ms(hs))

	if o.Count > 0 {
		p, err := t.Ping(ctx, o.Target, o.Count, o.Interval, o.Timeout)
		switch {
		case err != nil:
			rep.Failed++
			line(w, "check_failed", i18n.T("check_name_ping"), err)
		case p.Received == 0:
			rep.Failed++
			rep.Ping = &p
			line(w, "check_ping_fail", p.Target, p.Sent)
		default:
			rep.Ping = &p
			line(w, "check_ping", p.Target, p.Received, p.Sent, p.Loss(), ms(p.Min), ms(p.Avg), ms(p.Max))
		}
	}

	client := t.HTTPClient()
	defer client.CloseIdleConnections()
	httpTimeout := 5 * o.Timeout
	if o.URL != "" {
		h, err := HTTPProbe(ctx, client, o.URL, httpTimeout)
		if err != nil {
			rep.Failed++
			line(w, "check_failed", i18n.T("check_name_http"), err)
		} else {
			rep.HTTP = &h
			repeat := "-"
			if h.Repeat > 0 {
				repeat = ms(h.Repeat)
			}
			line(w, "check_http", h.URL, h.Status, ms(h.First), repeat)
		}
	}
	if ex, err := Exit(ctx, client, httpTimeout); err != nil {
		rep.Failed++
		line(w, "check_failed", i18n.T("check_name_exit"), err)
	} else {
		rep.Exit = &ex
		line(w, "check_exit", ex.IP, ex.Country, ex.Colo, ex.Warp)
	}

	if o.Speed {
		line(w, "check_speed_start")
		so := o.SpeedOpts
		if o.Progress != nil && so.Progress == nil {
			so.Progress = func(stage string, mbps float64) {
				fmt.Fprintf(o.Progress, "\r  %s: %8.2f Mbit/s ", i18n.T("check_stage_"+stage), mbps)
			}
		}
		sp, err := Speed(ctx, client, so)
		if o.Progress != nil {
			fmt.Fprint(o.Progress, "\r\033[K")
		}
		if sp.Server != "" {
			line(w, "check_speed_server", sp.Sponsor, sp.Server, sp.Country, sp.DistanceKm, sp.ServerID)
		}
		if sp.Latency > 0 {
			line(w, "check_speed_latency", ms(sp.Latency), ms(sp.Jitter))
		}
		if sp.Download >= 0 {
			line(w, "check_speed_down", sp.Download)
		}
		if sp.Upload >= 0 {
			line(w, "check_speed_up", sp.Upload)
		}
		if err != nil {
			rep.Failed++
			line(w, "check_failed", i18n.T("check_name_speed"), err)
		} else {
			rep.Speed = &sp
		}
	}
	return rep, nil
}
