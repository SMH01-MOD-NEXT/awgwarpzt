// Package bulk builds the config lists for mass checks: every endpoint of the
// saved WARP and Zero Trust profiles, every Proton server of the saved Proton
// accounts, or a set of config files. Configs are rendered exactly like the
// generator does, so the check covers what the user would export.
package bulk

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/profile"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
)

// Item groups.
const (
	GroupWarp   = profile.KindWarp
	GroupZT     = profile.KindZT
	GroupProton = profile.KindProton
	GroupFile   = "file"
)

// Kinds are the profile kinds a mass check can cover (MASQUE cannot: the
// checker speaks WireGuard / AmneziaWG only).
var Kinds = []string{GroupWarp, GroupZT, GroupProton}

// Endpoint sets.
const (
	SetSample   = "sample"   // WARP: one address per community range
	SetVerified = "verified" // Zero Trust: endpoints that carried traffic
	SetPassed   = "passed"   // Zero Trust: endpoints that answered the scan
	SetAll      = "all"      // every catalogued address
)

// Options selects and renders the items.
type Options struct {
	Kinds         []string // subset of Kinds; empty means all
	Profile       string   // only the profile with this name
	Format        string   // config.FormatAmneziaWG (default) or config.FormatWireGuard
	Variant       int      // AmneziaWG masking for WARP / Zero Trust (config.Options.Variant)
	WarpSet       string   // SetSample (default) or SetAll
	ZTSet         string   // SetVerified (default), SetPassed or SetAll
	ProtonPreset  string   // empty means proton.DefaultPreset
	ProtonPort    int      // 0 means proton.DefaultPort
	ProtonCountry string   // ISO country code filter, empty means all
}

// Result is the outcome of FromProfiles.
type Result struct {
	Items   []check.Item
	Skipped []string // profiles that cannot be checked (MASQUE)
	Errors  []error  // per-profile failures (Proton API), the rest still runs
	Dirty   bool     // profiles changed (Proton tokens, certificate): save them
}

// ErrBadSet reports an unknown endpoint set name.
var ErrBadSet = errors.New("unknown endpoint set")

// ErrBadFormat reports a config format the checker cannot run.
var ErrBadFormat = errors.New("format cannot be checked")

func (o Options) wants(kind string) bool {
	return len(o.Kinds) == 0 || slices.Contains(o.Kinds, kind)
}

// Validate checks the option values.
func (o Options) Validate() error {
	for _, k := range o.Kinds {
		if !slices.Contains(Kinds, k) {
			return fmt.Errorf("%w %q", ErrBadSet, k)
		}
	}
	switch o.WarpSet {
	case "", SetSample, SetAll:
	default:
		return fmt.Errorf("%w %q", ErrBadSet, o.WarpSet)
	}
	switch o.ZTSet {
	case "", SetVerified, SetPassed, SetAll:
	default:
		return fmt.Errorf("%w %q", ErrBadSet, o.ZTSet)
	}
	switch o.Format {
	case "", config.FormatAmneziaWG, config.FormatWireGuard:
	default:
		return fmt.Errorf("%w: %q", ErrBadFormat, o.Format)
	}
	return nil
}

// WarpHosts returns the consumer WARP addresses for a set: SetSample keeps
// the first address of every community range, SetAll keeps all of them. The
// 162.159.193.0/24 range belongs to Zero Trust and is left out.
func WarpHosts(set string) []string {
	var out []string
	for _, h := range endpoints.Endpoints() {
		if strings.HasPrefix(h, "162.159.193.") {
			continue
		}
		if set == SetAll || strings.HasSuffix(h, ".1") {
			out = append(out, h)
		}
	}
	return out
}

// ZTEndpoints returns the Zero Trust endpoints of a set.
func ZTEndpoints(set string) []endpoints.Candidate {
	switch set {
	case SetPassed:
		return endpoints.ZTCandidates(true)
	case SetAll:
		return endpoints.ZTCandidates(false)
	default:
		return endpoints.ZTVerified()
	}
}

func item(group, name, conf string, err error) check.Item {
	it := check.Item{Group: group, Name: name, Err: err}
	if err == nil {
		it.Conf, it.Err = check.ParseConf(strings.NewReader(conf))
	}
	return it
}

func endpointName(profileName, host string, port int) string {
	return profileName + " " + net.JoinHostPort(host, strconv.Itoa(port))
}

// FromProfiles builds the items for the saved profiles. pc is used for the
// Proton server list and may be nil when Proton is not requested.
func FromProfiles(ctx context.Context, ps []*profile.Profile, o Options, pc *proton.Client) (Result, error) {
	var res Result
	if err := o.Validate(); err != nil {
		return res, err
	}
	copts := config.Options{Format: o.Format, Variant: o.Variant}
	for _, p := range ps {
		if o.Profile != "" && p.Name != o.Profile {
			continue
		}
		kind := p.Kind()
		if !o.wants(kind) {
			if kind == profile.KindMasque && o.Profile == p.Name {
				res.Skipped = append(res.Skipped, p.Name)
			}
			continue
		}
		switch kind {
		case profile.KindWarp:
			// The registered endpoint first, then the catalogue.
			c, err := config.Render(p.Device, copts)
			res.Items = append(res.Items, item(GroupWarp, p.Name+" "+p.Device.Endpoint, c, err))
			for _, h := range WarpHosts(o.WarpSet) {
				for _, port := range endpoints.OfficialPorts {
					oo := copts
					oo.Endpoint, oo.Port = h, port
					c, err := config.Render(p.Device, oo)
					res.Items = append(res.Items, item(GroupWarp, endpointName(p.Name, h, port), c, err))
				}
			}
		case profile.KindZT:
			for _, cand := range ZTEndpoints(o.ZTSet) {
				oo := copts
				oo.Endpoint, oo.Port = cand.Host, cand.Port
				c, err := config.Render(p.Device, oo)
				res.Items = append(res.Items, item(GroupZT, endpointName(p.Name, cand.Host, cand.Port), c, err))
			}
		case profile.KindProton:
			if pc == nil {
				continue
			}
			servers, dirty, err := ProtonServers(ctx, pc, p.Proton)
			res.Dirty = res.Dirty || dirty
			if err != nil {
				res.Errors = append(res.Errors, fmt.Errorf("%s: %w", p.Name, err))
				continue
			}
			po := proton.Options{Preset: o.ProtonPreset, Port: o.ProtonPort}
			for _, srv := range servers {
				if o.ProtonCountry != "" && !strings.EqualFold(srv.ExitCountry, o.ProtonCountry) {
					continue
				}
				c, err := proton.Render(p.Proton, srv, po)
				name := p.Name + " " + srv.Name
				if srv.City != "" {
					name += " (" + srv.City + ")"
				}
				res.Items = append(res.Items, item(GroupProton, name, c, err))
			}
		case profile.KindMasque:
			res.Skipped = append(res.Skipped, p.Name)
		}
	}
	return res, nil
}

// ProtonServers renews a certificate that is about to expire and fetches the
// server list, refreshing the session if Proton asks for it. dirty tells the
// caller to save the profiles (new tokens or certificate expiry).
func ProtonServers(ctx context.Context, c *proton.Client, a *proton.Account) (servers []proton.Server, dirty bool, err error) {
	if a == nil {
		return nil, false, errors.New("no Proton account")
	}
	if a.CertExpires != 0 && time.Unix(a.CertExpires, 0).Before(time.Now().Add(24*time.Hour)) {
		if _, err := c.WithAuth(ctx, a, func() error { return c.RegisterCertificate(ctx, a) }); err != nil {
			return nil, true, err
		}
		dirty = true
	}
	refreshed, err := c.WithAuth(ctx, a, func() (e error) { servers, e = c.FetchServers(ctx, a); return })
	return servers, dirty || refreshed, err
}

// FromPaths builds items from config files and directories (every *.conf
// directly inside). MASQUE (mihomo YAML) files are returned as skipped.
func FromPaths(paths []string) (items []check.Item, skipped []string, err error) {
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, nil, err
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		m, err := filepath.Glob(filepath.Join(p, "*.conf"))
		if err != nil {
			return nil, nil, err
		}
		slices.Sort(m)
		files = append(files, m...)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			items = append(items, check.Item{Group: GroupFile, Name: f, Err: err})
			continue
		}
		if check.IsMasque(data) {
			skipped = append(skipped, f)
			continue
		}
		items = append(items, item(GroupFile, filepath.Base(f), string(data), nil))
	}
	return items, skipped, nil
}
