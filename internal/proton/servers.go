package proton

import (
	"context"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// Server is a Proton logical server reachable over WireGuard.
type Server struct {
	ID          string
	Name        string
	ExitCountry string
	City        string
	Tier        int
	Load        float64 // 100 when unknown
	Score       float64 // +Inf when unknown
	EntryIP     string
	PublicKey   string
}

type physical struct {
	EntryIP         string `json:"EntryIP"`
	X25519PublicKey string `json:"X25519PublicKey"`
	Status          int    `json:"Status"`
}

type logical struct {
	ID          string     `json:"ID"`
	Name        string     `json:"Name"`
	ExitCountry string     `json:"ExitCountry"`
	City        string     `json:"City"`
	Tier        int        `json:"Tier"`
	Load        *float64   `json:"Load"`
	Score       *float64   `json:"Score"`
	Status      *int       `json:"Status"`
	Servers     []physical `json:"Servers"`
}

type load struct {
	ID    string   `json:"ID"`
	Load  *float64 `json:"Load"`
	Score *float64 `json:"Score"`
}

// FetchServers returns the servers the account may use, sorted by country
// and then by load (src/lib/servers.js prepareServers).
func (c *Client) FetchServers(ctx context.Context, a *Account) ([]Server, error) {
	p, au := a.profile(), auth{a.UID, a.AccessToken}
	var lg struct {
		LogicalServers []logical `json:"LogicalServers"`
	}
	if err := c.call(ctx, http.MethodGet, "/vpn/v2/logicals?WithEntriesForProtocols=wireguard&WithState=true", p, au, nil, &lg); err != nil {
		return nil, err
	}
	var ld struct {
		LogicalServers []load `json:"LogicalServers"`
	}
	if err := c.call(ctx, http.MethodGet, "/vpn/v1/loads", p, au, nil, &ld); err != nil {
		return nil, err
	}
	var vpn struct {
		VPN struct {
			MaxTier int `json:"MaxTier"`
		} `json:"VPN"`
	}
	if err := c.call(ctx, http.MethodGet, "/vpn/v2", p, au, nil, &vpn); err != nil {
		return nil, err
	}
	return prepare(lg.LogicalServers, ld.LogicalServers, vpn.VPN.MaxTier), nil
}

func prepare(logicals []logical, loads []load, maxTier int) []Server {
	live := make(map[string]load, len(loads))
	for _, l := range loads {
		live[l.ID] = l
	}
	var out []Server
	for _, l := range logicals {
		if l.Tier > maxTier || (l.Status != nil && *l.Status != 1) {
			continue
		}
		i := slices.IndexFunc(l.Servers, func(p physical) bool { return p.Status == 1 && p.X25519PublicKey != "" })
		if i < 0 {
			continue
		}
		e := l.Servers[i]
		if _, err := netip.ParseAddr(e.EntryIP); err != nil || !reKey.MatchString(e.X25519PublicKey) {
			continue
		}
		s := Server{ID: l.ID, Name: l.Name, ExitCountry: l.ExitCountry, City: l.City, Tier: l.Tier,
			Load: 100, Score: math.Inf(1), EntryIP: e.EntryIP, PublicKey: e.X25519PublicKey}
		lv, ok := live[l.ID]
		switch {
		case ok && lv.Load != nil:
			s.Load = *lv.Load
		case l.Load != nil:
			s.Load = *l.Load
		}
		switch {
		case ok && lv.Score != nil:
			s.Score = *lv.Score
		case l.Score != nil:
			s.Score = *l.Score
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(x, y Server) int {
		if c := strings.Compare(x.ExitCountry, y.ExitCountry); c != 0 {
			return c
		}
		return cmpFloat(x.Load, y.Load)
	})
	return out
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Fastest returns the server with the lowest score, then the lowest load.
func Fastest(servers []Server) (Server, bool) {
	if len(servers) == 0 {
		return Server{}, false
	}
	best := servers[0]
	for _, s := range servers[1:] {
		if s.Score != best.Score {
			if s.Score < best.Score {
				best = s
			}
			continue
		}
		if s.Load < best.Load {
			best = s
		}
	}
	return best, true
}

// Country groups the servers of one exit country.
type Country struct {
	Code    string
	Servers []Server
	Fastest Server
}

// ByCountry groups servers by exit country, best score first.
func ByCountry(servers []Server) []Country {
	idx := map[string]int{}
	var out []Country
	for _, s := range servers {
		i, ok := idx[s.ExitCountry]
		if !ok {
			i = len(out)
			idx[s.ExitCountry] = i
			out = append(out, Country{Code: s.ExitCountry})
		}
		out[i].Servers = append(out[i].Servers, s)
	}
	for i := range out {
		out[i].Fastest, _ = Fastest(out[i].Servers)
	}
	slices.SortStableFunc(out, func(x, y Country) int {
		if c := cmpFloat(x.Fastest.Score, y.Fastest.Score); c != 0 {
			return c
		}
		return strings.Compare(x.Code, y.Code)
	})
	return out
}
