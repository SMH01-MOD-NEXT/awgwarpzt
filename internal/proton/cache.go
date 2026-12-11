package proton

import (
	"encoding/json"
	"math"
	"slices"
	"time"
)

// FreeTier is the server tier available to guest (free) sessions.
const FreeTier = 0

// serverJSON is the cached form of Server. JSON cannot encode +Inf, so an
// unknown score is omitted and restored as +Inf.
type serverJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	ExitCountry string   `json:"exit_country"`
	City        string   `json:"city,omitempty"`
	Tier        int      `json:"tier"`
	Load        float64  `json:"load"`
	Score       *float64 `json:"score,omitempty"`
	EntryIP     string   `json:"entry_ip"`
	PublicKey   string   `json:"public_key"`
}

// MarshalJSON implements json.Marshaler.
func (s Server) MarshalJSON() ([]byte, error) {
	j := serverJSON{ID: s.ID, Name: s.Name, ExitCountry: s.ExitCountry, City: s.City, Tier: s.Tier,
		Load: s.Load, EntryIP: s.EntryIP, PublicKey: s.PublicKey}
	if !math.IsInf(s.Score, 0) && !math.IsNaN(s.Score) {
		j.Score = &s.Score
	}
	return json.Marshal(j)
}

// UnmarshalJSON implements json.Unmarshaler.
func (s *Server) UnmarshalJSON(b []byte) error {
	var j serverJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	*s = Server{ID: j.ID, Name: j.Name, ExitCountry: j.ExitCountry, City: j.City, Tier: j.Tier,
		Load: j.Load, Score: math.Inf(1), EntryIP: j.EntryIP, PublicKey: j.PublicKey}
	if j.Score != nil {
		s.Score = *j.Score
	}
	return nil
}

// CacheServers stores the free servers of a fresh server list in the account,
// so configs can be generated and checked later without reaching the Proton
// API (which may be blocked where the configs are used). Entries without a
// valid entry IP or key are dropped: Render would reject them anyway.
func (a *Account) CacheServers(servers []Server, now time.Time) {
	a.Servers = slices.DeleteFunc(slices.Clone(servers), func(s Server) bool {
		return s.Tier != FreeTier || !reKey.MatchString(s.PublicKey) || s.EntryIP == ""
	})
	a.ServersFetched = now.Unix()
}

// CachedAt returns when the server cache was filled (zero when never).
func (a *Account) CachedAt() time.Time {
	if a.ServersFetched == 0 {
		return time.Time{}
	}
	return time.Unix(a.ServersFetched, 0)
}

// CertExpired reports whether the registered key certificate has expired;
// Proton servers then reject the WireGuard key. Unknown expiry counts as valid.
func (a *Account) CertExpired(now time.Time) bool {
	return a.CertExpires != 0 && !time.Unix(a.CertExpires, 0).After(now)
}
