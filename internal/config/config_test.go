package config

import (
	"strings"
	"testing"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

func sample() *warp.Device {
	return &warp.Device{
		PrivateKey: "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=",
		PublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Endpoint:   "162.159.193.10:2408",
		AddressV4:  "172.16.0.2",
		AddressV6:  "2606:4700:110:8949::2",
		Reserved:   []int{1, 2, 3},
	}
}

func TestWireGuard(t *testing.T) {
	out, err := Render(sample(), Options{Format: FormatWireGuard})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Reserved") || !strings.Contains(out, "Endpoint = 162.159.193.10:2408") {
		t.Fatalf("unexpected config:\n%s", out)
	}
}

func TestAmneziaVariants(t *testing.T) {
	for v := 1; v <= 3; v++ {
		out, err := Render(sample(), Options{Format: FormatAmneziaWG, Variant: v})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Jc = 4", "Jmin = 40", "Jmax = 70", "H1 = 1\n", "H2 = 2\n", "H3 = 3\n", "H4 = 4\n", "I1 = <b 0x", "\n\n[Peer]"} {
			if !strings.Contains(out, want) {
				t.Errorf("variant %d missing %q", v, want)
			}
		}
		if strings.Contains(out, "Reserved") {
			t.Errorf("variant %d must not contain Reserved", v)
		}
	}
}

func TestWireSock(t *testing.T) {
	out, err := Render(sample(), Options{Format: FormatWireSock})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Ip = quic") || !strings.Contains(out, "H1 = 1\n") || strings.Contains(out, "I1 = ") || strings.Contains(out, "Reserved") {
		t.Fatalf("unexpected wiresock config:\n%s", out)
	}
}

func TestEndpointOverride(t *testing.T) {
	out, err := Render(sample(), Options{Format: FormatWireGuard, Endpoint: "2606:4700:d0::a29f:c001", Port: 500})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Endpoint = [2606:4700:d0::a29f:c001]:500") {
		t.Fatalf("override failed:\n%s", out)
	}
	if _, err := Render(sample(), Options{Endpoint: "bad host"}); err == nil {
		t.Fatal("expected invalid host error")
	}
}

func TestLegacyEngageEndpoint(t *testing.T) {
	d := sample()
	d.Endpoint = "engage.cloudflareclient.com:2408"
	out, err := Render(d, Options{Format: FormatWireGuard})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Endpoint = "+DefaultZTEndpoint+":2408") {
		t.Fatalf("legacy endpoint not migrated:\n%s", out)
	}
}

func TestDNS(t *testing.T) {
	out, err := Render(sample(), Options{Format: FormatWireGuard})
	if err != nil || !strings.Contains(out, "DNS = 1.1.1.1, 1.0.0.1,") {
		t.Fatalf("default DNS missing (%v):\n%s", err, out)
	}
	out, err = Render(sample(), Options{Format: FormatAmneziaWG, DNS: []string{"181.215.40.49", "31.58.216.201"}})
	if err != nil || !strings.Contains(out, "DNS = 181.215.40.49, 31.58.216.201\n") {
		t.Fatalf("custom DNS missing (%v):\n%s", err, out)
	}
	if _, err := Render(sample(), Options{DNS: []string{"dns.example.com"}}); err == nil {
		t.Fatal("expected invalid DNS error")
	}
}
