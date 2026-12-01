package wgtest

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

var testNow = time.Unix(1764590000, 0)

func TestEchoRoundTrip(t *testing.T) {
	src, dst := netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("1.1.1.1")
	req := echoRequest(src, dst, 0x1234, 7)
	if checksum(req[:20]) != 0 || checksum(req[20:]) != 0 {
		t.Fatal("bad IP or ICMP checksum")
	}
	// Turn the request into the reply the far end would send.
	reply := append([]byte{}, req...)
	copy(reply[12:16], req[16:20])
	copy(reply[16:20], req[12:16])
	reply[20] = 0
	if seq, ok := parseEchoReply(reply, dst, 0x1234); !ok || seq != 7 {
		t.Fatalf("parseEchoReply = %d, %v", seq, ok)
	}
	if _, ok := parseEchoReply(reply, src, 0x1234); ok {
		t.Fatal("reply from the wrong address accepted")
	}
	if _, ok := parseEchoReply(req, dst, 0x1234); ok {
		t.Fatal("echo request accepted as reply")
	}
}

func TestSessionRoundTrip(t *testing.T) {
	a := &session{localIdx: 1, remoteIdx: 2}
	a.send[0], a.recv[0] = 1, 2
	b := &session{localIdx: 2, remoteIdx: 1, send: a.recv, recv: a.send}
	msg := []byte("hello through the tunnel")
	for i := 0; i < 3; i++ {
		pkt := a.seal(msg)
		if len(pkt)%16 != 0 {
			t.Fatalf("packet length %d not padded", len(pkt))
		}
		got, err := b.open(pkt)
		if err != nil || !bytes.HasPrefix(got, msg) {
			t.Fatalf("open: %v %q", err, got)
		}
	}
	if _, err := a.open(a.seal(msg)); err == nil {
		t.Fatal("packet for the other side accepted")
	}
}

func TestInitiationShape(t *testing.T) {
	k, err := ParseKeys("YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
	if err != nil {
		t.Fatal(err)
	}
	hs, pkt, err := k.initiation(testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != initiationLen || pkt[0] != msgInitiation || pkt[1]|pkt[2]|pkt[3] != 0 {
		t.Fatalf("bad initiation header % x", pkt[:4])
	}
	if _, err := k.consumeResponse(hs, make([]byte, responseLen)); err == nil {
		t.Fatal("garbage response accepted")
	}
}
