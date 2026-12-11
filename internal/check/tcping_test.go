package check

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func listenTCP(t *testing.T) (netip.AddrPort, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()), func() { ln.Close() }
}

// closedPort returns a loopback port with no listener (the kernel answers RST).
func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	return ap
}

func TestTCPingOpenAndRefused(t *testing.T) {
	ctx := context.Background()
	open, stop := listenTCP(t)
	defer stop()
	s := TCPing(ctx, open, 3, 0, time.Second)
	if s.Sent != 3 || s.Open != 3 || s.Loss() != 0 || s.Avg <= 0 || s.Min > s.Max {
		t.Fatalf("open: %+v", s)
	}
	s = TCPing(ctx, closedPort(t), 2, 0, time.Second)
	if s.Sent != 2 || s.Refused != 2 || s.Open != 0 || s.Loss() != 0 {
		t.Fatalf("refused: %+v", s)
	}
}

func TestTCPingCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s := TCPing(ctx, closedPort(t), 3, 0, time.Second); s.Sent != 0 {
		t.Fatalf("canceled: %+v", s)
	}
}

func TestRunTCPing(t *testing.T) {
	open, stop := listenTCP(t)
	defer stop()
	closed := closedPort(t)
	conf := func(ep string) *Conf { return &Conf{Endpoint: ep} }
	items := []Item{
		{Group: "file", Name: "closed", Conf: conf(closed.String())},
		{Group: "file", Name: "open", Conf: conf(open.String())},
		{Group: "file", Name: "open-dup", Conf: conf(open.String())},
		{Group: "file", Name: "bad", Conf: conf("no-port")},
		{Group: "file", Name: "broken", Err: context.DeadlineExceeded},
	}
	o := DefaultTCPOptions()
	o.Port, o.Count, o.Interval = 0, 2, 0
	probed := 0
	o.Progress = func(done, total, _ int) { probed = total }
	rs := RunTCPing(context.Background(), items, o)
	if probed != 2 {
		t.Fatalf("unique targets probed = %d, want 2", probed)
	}
	want := []TCPStatus{TCPRefused, TCPOpen, TCPOpen, TCPError, TCPError}
	for i, w := range want {
		if got := rs[i].Status(); got != w {
			t.Errorf("%s: status %v, want %v (%+v)", rs[i].Name, got, w, rs[i])
		}
	}
	SortTCPResults(rs)
	if rs[0].Status() != TCPOpen || rs[2].Status() != TCPRefused {
		t.Fatalf("sort order: %v %v %v", rs[0].Status(), rs[1].Status(), rs[2].Status())
	}
	var b strings.Builder
	PrintTCPing(&b, rs, 0, time.Second)
	if !strings.Contains(b.String(), open.String()) {
		t.Fatalf("table misses %s:\n%s", open, b.String())
	}
	b.Reset()
	if err := WriteTCPCSV(&b, rs); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(b.String(), "\n"); n != len(rs)+1 {
		t.Fatalf("csv rows = %d", n)
	}
}

func TestRunTCPingFixedPort(t *testing.T) {
	open, stop := listenTCP(t)
	defer stop()
	// The endpoint port (UDP) is ignored; the fixed TCP port is probed.
	items := []Item{{Group: "warp", Name: "a", Conf: &Conf{Endpoint: "127.0.0.1:2408"}},
		{Group: "warp", Name: "b", Conf: &Conf{Endpoint: "127.0.0.1:500"}}}
	o := DefaultTCPOptions()
	o.Port, o.Count, o.Interval = int(open.Port()), 1, 0
	rs := RunTCPing(context.Background(), items, o)
	for _, r := range rs {
		if r.Target != open || r.Status() != TCPOpen {
			t.Fatalf("%s: %+v", r.Name, r)
		}
	}
}
