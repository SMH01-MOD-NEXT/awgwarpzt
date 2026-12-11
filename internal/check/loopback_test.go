package check

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"golang.org/x/crypto/curve25519"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/netstack"
)

func keypair(t *testing.T) (priv, pub string, privHex string) {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	priv = base64.StdEncoding.EncodeToString(k)
	h, _ := keyHex(priv)
	return priv, base64.StdEncoding.EncodeToString(p), h
}

// awgParams must match on both sides, otherwise packets are dropped.
const awgParams = "Jc = 3\nJmin = 10\nJmax = 50\nS1 = 15\nS2 = 20\nH1 = 1001\nH2 = 1002\nH3 = 1003\nH4 = 1004\n"

// TestLoopback runs a real AmneziaWG server on 127.0.0.1 (also in netstack)
// and checks handshake, ping and HTTP through a client built from a parsed
// config: the full path the "check" command uses, minus the internet.
func TestLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	cPriv, cPub, _ := keypair(t)
	sPriv, sPub, sPrivHex := keypair(t)

	srvAddr := netip.MustParseAddr("10.66.0.1")
	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{srvAddr}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer sdev.Close()
	srvConf, err := ParseConf(strings.NewReader("[Interface]\nPrivateKey = " + sPriv + "\nAddress = 10.66.0.1/32\n" + awgParams +
		"[Peer]\nPublicKey = " + cPub + "\nEndpoint = 127.0.0.1:1\n"))
	if err != nil {
		t.Fatal(err)
	}
	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\nlisten_port=0\n", sPrivHex)
	for _, kv := range srvConf.AWG {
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
	port := ""
	for _, l := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(l, "listen_port="); ok {
			port = v
		}
	}
	if p, _ := strconv.Atoi(port); p == 0 {
		t.Fatalf("server port unknown:\n%s", state)
	}

	ln, err := snet.ListenTCP(&net.TCPAddr{IP: srvAddr.AsSlice(), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
	}()
	defer ln.Close()

	c, err := ParseConf(strings.NewReader("[Interface]\nPrivateKey = " + cPriv + "\nAddress = 10.66.0.2/32\n" + awgParams +
		"[Peer]\nPublicKey = " + sPub + "\nAllowedIPs = 10.66.0.0/24\nEndpoint = 127.0.0.1:" + port + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tun, err := Up(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	hs, err := tun.Handshake(ctx, srvAddr, 5*time.Second)
	if err != nil || hs <= 0 {
		t.Fatalf("handshake: %v %v", hs, err)
	}
	p, err := tun.Ping(ctx, srvAddr, 3, 50*time.Millisecond, 2*time.Second)
	if err != nil || p.Received != 3 || p.Loss() != 0 || p.Avg <= 0 {
		t.Fatalf("ping: %+v %v", p, err)
	}
	client := tun.HTTPClient()
	defer client.CloseIdleConnections()
	h, err := HTTPProbe(ctx, client, "http://10.66.0.1/generate_204", 5*time.Second)
	if err != nil || h.Status != http.StatusNoContent || h.First <= 0 || h.Repeat <= 0 {
		t.Fatalf("http: %+v %v", h, err)
	}

	// A client with different AWG headers must not get a handshake.
	bad, _ := ParseConf(strings.NewReader("[Interface]\nPrivateKey = " + cPriv + "\nAddress = 10.66.0.2/32\nH1 = 7\n" +
		"[Peer]\nPublicKey = " + sPub + "\nEndpoint = 127.0.0.1:" + port + "\n"))
	bt, err := Up(ctx, bad)
	if err != nil {
		t.Fatal(err)
	}
	defer bt.Close()
	if _, err := bt.Handshake(ctx, srvAddr, 1500*time.Millisecond); err != ErrNoHandshake {
		t.Fatalf("mismatched AWG params: err = %v, want ErrNoHandshake", err)
	}
}
