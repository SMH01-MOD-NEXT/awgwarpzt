package tui

import "testing"

func TestDefaultFileName(t *testing.T) {
	cases := map[string]string{
		"warp":                  "warp-awg.conf",
		"../evil/name":          "evilname-awg.conf",
		"verylongprofilename42": "verylongpro-awg.conf",
		"":                      "warp-awg.conf",
	}
	for in, want := range cases {
		if got := DefaultFileName(in, "amneziawg"); got != want {
			t.Errorf("DefaultFileName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := DefaultFileName("a", "wireguard"); got != "a-wg.conf" {
		t.Errorf("wireguard: %q", got)
	}
}

func TestSplitEndpoint(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
		err  bool
	}{
		{"", "", 0, false},
		{"8.39.204.1", "8.39.204.1", 0, false},
		{"8.39.204.1:500", "8.39.204.1", 500, false},
		{"[2606:4700:100::a29f:c104]:2408", "[2606:4700:100::a29f:c104]", 2408, false},
		{"2606:4700:100::a29f:c104", "2606:4700:100::a29f:c104", 0, false},
		{"8.39.204.1:1", "", 0, true},
	}
	for _, c := range cases {
		h, p, err := SplitEndpoint(c.in)
		if (err != nil) != c.err || h != c.host || p != c.port {
			t.Errorf("SplitEndpoint(%q) = %q, %d, %v", c.in, h, p, err)
		}
	}
}

func TestDefaultFileNameKinds(t *testing.T) {
	if got := DefaultFileName("masque", formatMasque); got != "masque-msq.yaml" {
		t.Errorf("masque: %q", got)
	}
	if got := DefaultFileName("NL-FREE#12", formatProton); got != "NL-FREE12-pvpn.conf" {
		t.Errorf("proton: %q", got)
	}
}
