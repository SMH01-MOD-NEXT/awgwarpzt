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
