package check

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/netstack"
	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// Tunnel is a user-space AmneziaWG tunnel. All traffic sent through Net
// leaves via the configured peer; the host routing table is not touched.
type Tunnel struct {
	dev      *device.Device
	Net      *netstack.Net
	Endpoint netip.AddrPort
	started  time.Time
}

var fallbackDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// ResolveEndpoint turns host:port into an address, preferring IPv4.
func ResolveEndpoint(ctx context.Context, ep string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%s: %w", ep, err)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("%s: no addresses", host)
	}
	best := addrs[0].Unmap()
	for _, a := range addrs {
		if a.Unmap().Is4() {
			best = a.Unmap()
			break
		}
	}
	return netip.AddrPortFrom(best, uint16(p)), nil
}

// Up resolves the endpoint and starts the tunnel. Close must be called.
func Up(ctx context.Context, c *Conf) (*Tunnel, error) {
	ep, err := ResolveEndpoint(ctx, c.Endpoint)
	if err != nil {
		return nil, fmt.Errorf(i18n.T("check_err_endpoint"), c.Endpoint, err)
	}
	dns := c.DNS
	if len(dns) == 0 {
		dns = fallbackDNS
	}
	tdev, tnet, err := netstack.CreateNetTUN(c.LocalAddrs(), dns, c.MTU)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(c.UAPI(ep)); err != nil {
		dev.Close()
		return nil, fmt.Errorf(i18n.T("check_err_awg"), err)
	}
	t := &Tunnel{dev: dev, Net: tnet, Endpoint: ep, started: time.Now()}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return t, nil
}

// Close stops the device and releases the UDP socket.
func (t *Tunnel) Close() { t.dev.Close() }

func (t *Tunnel) lastHandshake() time.Time {
	s, err := t.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var sec, nsec int64
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// ErrNoHandshake means the peer never answered the handshake initiation.
var ErrNoHandshake = errors.New("no handshake")

// Handshake triggers a handshake by sending one packet into the tunnel and
// waits until the peer answers. It returns the initiation-to-response time.
// WireGuard retries the initiation every 5 s, so a timeout of 10-15 s gives
// the peer two or three chances.
func (t *Tunnel) Handshake(ctx context.Context, kick netip.Addr, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	if uc, err := t.Net.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(kick, 9)); err == nil {
		_, _ = uc.Write([]byte{0}) // any outgoing packet starts the handshake
		_ = uc.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if hs := t.lastHandshake(); !hs.IsZero() {
			d := hs.Sub(start)
			if d < 0 {
				d = time.Since(start)
			}
			return d, nil
		}
		select {
		case <-ctx.Done():
			return 0, ErrNoHandshake
		case <-tick.C:
		}
	}
}

// PingResult summarises ICMP echo through the tunnel.
type PingResult struct {
	Target         netip.Addr
	Sent, Received int
	Min, Avg, Max  time.Duration
}

// Loss is the packet loss in percent.
func (r PingResult) Loss() float64 {
	if r.Sent == 0 {
		return 100
	}
	return float64(r.Sent-r.Received) * 100 / float64(r.Sent)
}

// Ping sends count ICMP echo requests to target through the tunnel.
func (t *Tunnel) Ping(ctx context.Context, target netip.Addr, count int, interval, timeout time.Duration) (PingResult, error) {
	res := PingResult{Target: target}
	network, proto := "ping4", 1
	var reqType icmp.Type = ipv4.ICMPTypeEcho
	if target.Is6() {
		network, proto, reqType = "ping6", 58, ipv6.ICMPTypeEchoRequest
	}
	pc, err := t.Net.DialContext(ctx, network, target.String())
	if err != nil {
		return res, err
	}
	defer pc.Close()
	id := rand.IntN(1 << 16)
	payload := []byte("awgwarpzt-check!")
	buf := make([]byte, 1500)
	var total time.Duration
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		seq := i + 1
		msg, _ := (&icmp.Message{Type: reqType, Body: &icmp.Echo{ID: id, Seq: seq, Data: payload}}).Marshal(nil)
		begin := time.Now()
		if _, err := pc.Write(msg); err != nil {
			return res, err
		}
		res.Sent++
		_ = pc.SetReadDeadline(begin.Add(timeout))
		for {
			n, err := pc.Read(buf)
			if err != nil {
				break // timeout: counted as lost
			}
			m, err := icmp.ParseMessage(proto, buf[:n])
			if err != nil {
				continue
			}
			echo, ok := m.Body.(*icmp.Echo)
			if !ok || echo.Seq != seq {
				continue // late reply of an earlier probe or another ICMP type
			}
			rtt := time.Since(begin)
			res.Received++
			total += rtt
			if res.Min == 0 || rtt < res.Min {
				res.Min = rtt
			}
			if rtt > res.Max {
				res.Max = rtt
			}
			break
		}
		if wait := interval - time.Since(begin); wait > 0 && i < count-1 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
	if res.Received > 0 {
		res.Avg = total / time.Duration(res.Received)
	}
	return res, nil
}

// HTTPClient returns a client whose connections (and DNS lookups) all go
// through the tunnel.
func (t *Tunnel) HTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext:           t.Net.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       30 * time.Second,
	}}
}
