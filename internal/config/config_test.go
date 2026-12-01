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
	if strings.Contains(out, "\nReserved = ") || !strings.Contains(out, "# Reserved = 1, 2, 3") || !strings.Contains(out, "Endpoint = 162.159.193.10:2408") {
		t.Fatalf("unexpected config:\n%s", out)
	}
}

func TestAmneziaVariants(t *testing.T) {
	for v := 1; v <= 3; v++ {
		out, err := Render(sample(), Options{Format: FormatAmneziaWG, Variant: v})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Jc = 4", "Jmin = 40", "Jmax = 70", "H1 = 50462977", "H2 = 50462978", "H3 = 50462979", "H4 = 50462980", "I1 = <b 0x", "\n\n[Peer]"} {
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
	if !strings.Contains(out, "Ip = quic") || !strings.Contains(out, "H1 = 50462977") || strings.Contains(out, "I1 = ") || strings.Contains(out, "Reserved") {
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

func TestHeaderValues(t *testing.T) {
	zero := headerValues([]int{0, 0, 0})
	for i, want := range []string{"1", "2", "3", "4"} {
		if got := zero["H"+string(rune('1'+i))]; got != want {
			t.Errorf("zero client_id H%d = %s, want %s", i+1, got, want)
		}
	}
	// client_id bytes 0xAB 0xCD 0xEF -> little-endian 01 AB CD EF.
	if got := headerValues([]int{0xAB, 0xCD, 0xEF})["H1"]; got != "4023233281" {
		t.Errorf("H1 = %s, want 4023233281", got)
	}
}
