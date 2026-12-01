package dns

import "testing"

func TestPresets(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Presets {
		if seen[p.ID] {
			t.Errorf("duplicate preset %q", p.ID)
		}
		seen[p.ID] = true
		if len(p.Servers) == 0 {
			t.Errorf("%s: no servers", p.ID)
		}
		if err := Validate(p.Servers); err != nil {
			t.Errorf("%s: %v", p.ID, err)
		}
		switch p.Group {
		case GroupPublic, GroupFilter, GroupSmart:
		default:
			t.Errorf("%s: unknown group %q", p.ID, p.Group)
		}
	}
	if _, ok := Find(Default); !ok {
		t.Fatal("default preset missing")
	}
}

func TestParseList(t *testing.T) {
	got, err := ParseList("181.215.40.49, 31.58.216.201 2606:4700:4700::1111")
	if err != nil || len(got) != 3 || got[2] != "2606:4700:4700::1111" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "1.2.3", "dns.example.com"} {
		if _, err := ParseList(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}
