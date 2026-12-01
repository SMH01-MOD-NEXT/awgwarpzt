package endpoints

import "testing"

func TestValidatePort(t *testing.T) {
	if !ValidatePort(2408) {
		t.Error("2408 should be valid")
	}
	if ValidatePort(12345) {
		t.Error("12345 should be invalid")
	}
}

func TestNormalizeHost(t *testing.T) {
	if _, err := NormalizeHost("engage.cloudflareclient.com"); err != nil {
		t.Error(err)
	}
	if _, err := NormalizeHost("162.159.193.10"); err != nil {
		t.Error(err)
	}
	if _, err := NormalizeHost("999.1.1.1"); err == nil {
		t.Error("expected invalid IPv4")
	}
	if _, err := NormalizeHost("bad host"); err == nil {
		t.Error("expected invalid host")
	}
}

func TestEndpointsCatalog(t *testing.T) {
	if len(Endpoints()) == 0 {
		t.Error("catalog should not be empty")
	}
}

func TestZTCandidates(t *testing.T) {
	all, passed := ZTCandidates(false), ZTCandidates(true)
	if len(passed) == 0 || len(all) <= len(passed) {
		t.Fatalf("all=%d passed=%d", len(all), len(passed))
	}
	for _, c := range all {
		if h, err := NormalizeHost(c.Host); err != nil || h != c.Host || !ValidatePort(c.Port) {
			t.Errorf("bad candidate %+v (%v)", c, err)
		}
	}
	for _, c := range passed {
		if !c.Passed {
			t.Errorf("%+v not marked passed", c)
		}
	}
}
