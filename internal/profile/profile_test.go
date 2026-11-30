package profile

import (
	"testing"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

func TestSaveLoad(t *testing.T) {
	t.Setenv("AWGWARPZT_HOME", t.TempDir())
	ps := Upsert(nil, &Profile{Name: "a", Device: &warp.Device{AddressV4: "172.16.0.2"}})
	ps = Upsert(ps, &Profile{Name: "b"})
	ps = Upsert(ps, &Profile{Name: "a", Email: "x@y.z"})
	if len(ps) != 2 {
		t.Fatalf("upsert: %d", len(ps))
	}
	if err := Save(Delete(ps, "b")); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil || len(got) != 1 || got[0].Email != "x@y.z" {
		t.Fatalf("load: %v %v", got, err)
	}
}
