package profile

import (
	"encoding/json"
	"testing"
)

func TestKindBackwardsCompatible(t *testing.T) {
	cases := map[string]string{
		`{"name":"a","device":{"private_key":"k"}}`:                 KindZT,
		`{"name":"b","device":{"private_key":"k","consumer":true}}`: KindWarp,
		`{"name":"c","masque":{"private_key":"k"}}`:                 KindMasque,
		`{"name":"d","proton":{"uid":"u"}}`:                         KindProton,
	}
	for in, want := range cases {
		var p Profile
		if err := json.Unmarshal([]byte(in), &p); err != nil {
			t.Fatal(err)
		}
		if got := p.Kind(); got != want {
			t.Errorf("%s: Kind = %s, want %s", in, got, want)
		}
	}
}
