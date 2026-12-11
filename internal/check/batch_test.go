package check

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/netstack"
)

// startServer runs an AmneziaWG server (10.66.0.1, answers ICMP via
// netstack) on 127.0.0.1 that accepts the client key cPub.
func startServer(t *testing.T, cPub string) (sPub, port string) {
	t.Helper()
	sPriv, sPub, sPrivHex := keypair(t)
	_ = sPriv
	stun, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(sdev.Close)
	params, err := ParseConf(strings.NewReader("[Interface]\nPrivateKey = " + sPriv + "\nAddress = 10.66.0.1/32\n" + awgParams +
		"[Peer]\nPublicKey = " + cPub + "\nEndpoint = 127.0.0.1:1\n"))
	if err != nil {
		t.Fatal(err)
	}
	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\nlisten_port=0\n", sPrivHex)
	for _, kv := range params.AWG {
		fmt.Fprintf(&uapi, "%s=%s\n", kv.Key, kv.Value)
	}
	cpk, _ := keyHex(cPub)
	fmt.Fprintf(&uapi, "public_key=%s\nallowed_ip=10.66.0.2/32\n", cpk)
	if err := sdev.IpcSet(uapi.String()); err != nil {
		t.Fatal(err)
	}
	if err := sdev.Up(); err != nil {
		t.Fatal(err)
	}
	state, _ := sdev.IpcGet()
	for _, l := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(l, "listen_port="); ok {
			port = v
		}
	}
	if p, _ := strconv.Atoi(port); p == 0 {
		t.Fatalf("server port unknown:\n%s", state)
	}
	return sPub, port
}

// TestRunBatch checks several configs in parallel, including two tunnels
// with the same key (recovered by the sequential retry pass), one with
// mismatched AWG headers and one that failed to build.
func TestRunBatch(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	cPriv, cPub, _ := keypair(t)
	sPub, port := startServer(t, cPub)
	conf := func(extra string) *Conf {
		c, err := ParseConf(strings.NewReader("[Interface]\nPrivateKey = " + cPriv + "\nAddress = 10.66.0.2/32\n" + extra +
			"[Peer]\nPublicKey = " + sPub + "\nAllowedIPs = 10.66.0.0/24\nEndpoint = 127.0.0.1:" + port + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	items := []Item{
		{Group: "file", Name: "good1", Conf: conf(awgParams)},
		{Group: "file", Name: "bad-awg", Conf: conf("H1 = 7\n")},
		{Group: "file", Name: "broken", Err: errors.New("broken config")},
		{Group: "file", Name: "good2", Conf: conf(awgParams)},
	}
	o := DefaultOptions()
	o.Target = netip.MustParseAddr("10.66.0.1")
	o.Count, o.Interval, o.Timeout, o.HandshakeTimeout = 3, 50*time.Millisecond, 2*time.Second, 1500*time.Millisecond
	var calls int
	rs := RunBatch(t.Context(), items, BatchOptions{Check: o, Jobs: 4, Retry: 2,
		Progress: func(pass, done, total, ok int) { calls++ }})
	want := []Status{StatusOK, StatusNoHandshake, StatusError, StatusOK}
	for i, r := range rs {
		if r.Name != items[i].Name || r.Status != want[i] {
			t.Errorf("%s: status %s, want %s (err %v, ping %+v)", r.Name, r.Status, want[i], r.Err, r.Ping)
		}
	}
	if calls < len(items) {
		t.Errorf("progress called %d times", calls)
	}
	SortResults(rs)
	if rs[0].Status != StatusOK || rs[1].Status != StatusOK || rs[3].Status != StatusError {
		t.Errorf("sort order: %v %v %v %v", rs[0].Status, rs[1].Status, rs[2].Status, rs[3].Status)
	}
	var out bytes.Buffer
	PrintBatch(&out, rs, 0, time.Second)
	if !strings.Contains(out.String(), "good1") || strings.Contains(out.String(), "bad-awg") {
		t.Errorf("table:\n%s", out.String())
	}
	out.Reset()
	if err := WriteBatchCSV(&out, rs); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "\n"); n != len(rs)+1 || !strings.Contains(out.String(), ",no_handshake,") {
		t.Errorf("csv:\n%s", out.String())
	}
}

func TestStatusNames(t *testing.T) {
	if StatusOK.String() != "ok" || StatusSkipped.String() != "skipped" {
		t.Fatal(StatusOK.String(), StatusSkipped.String())
	}
}
