package proton

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func TestServerCache(t *testing.T) {
	k := WireGuardKey(make([]byte, 32))
	in := []Server{
		{ID: "a", Name: "NL-FREE#1", ExitCountry: "NL", City: "Amsterdam", Tier: 0, Load: 40, Score: 1.5, EntryIP: "185.107.56.1", PublicKey: k},
		{ID: "b", Name: "DE-FREE#2", ExitCountry: "DE", Tier: 0, Load: 100, Score: math.Inf(1), EntryIP: "185.107.56.2", PublicKey: k},
		{ID: "c", Name: "CH#1", ExitCountry: "CH", Tier: 2, Load: 10, Score: 1, EntryIP: "185.107.56.3", PublicKey: k},
		{ID: "d", Name: "NL-FREE#3", ExitCountry: "NL", Tier: 0, EntryIP: "185.107.56.4", PublicKey: "bad"},
	}
	a := &Account{UID: "u"}
	now := time.Unix(1_800_000_000, 0)
	a.CacheServers(in, now)
	if len(a.Servers) != 2 || a.Servers[0].ID != "a" || a.Servers[1].ID != "b" {
		t.Fatalf("cached %+v", a.Servers)
	}
	if !a.CachedAt().Equal(now) {
		t.Errorf("cached at %v", a.CachedAt())
	}
	if in[2].ID != "c" {
		t.Error("CacheServers modified its input")
	}

	// +Inf cannot be encoded in JSON: the cache must survive a save/load.
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var back Account
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Servers) != 2 || back.Servers[0] != a.Servers[0] || !math.IsInf(back.Servers[1].Score, 1) ||
		back.Servers[1].Name != "DE-FREE#2" || back.ServersFetched != a.ServersFetched {
		t.Errorf("round trip %+v", back.Servers)
	}

	var empty Account
	if !empty.CachedAt().IsZero() || empty.CertExpired(now) {
		t.Error("empty account: cache time or expiry set")
	}
	a.CertExpires = now.Add(-time.Hour).Unix()
	if !a.CertExpired(now) {
		t.Error("expired certificate not detected")
	}
	a.CertExpires = now.Add(time.Hour).Unix()
	if a.CertExpired(now) {
		t.Error("valid certificate reported as expired")
	}
}
