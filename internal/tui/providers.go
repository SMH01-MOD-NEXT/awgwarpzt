package tui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/masque"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/profile"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

// File name formats for the non-WireGuard generators.
const (
	formatMasque = "masque"
	formatProton = "proton"
)

func profileAddress(p *profile.Profile) string {
	switch {
	case p.Masque != nil:
		return p.Masque.AddressV4
	case p.Proton != nil:
		return proton.ClientAddress
	case p.Device != nil:
		return p.Device.AddressV4
	}
	return ""
}

// saveNew asks for a profile name (with a default) and stores the profile.
func (u *UI) saveNew(def string, pr *profile.Profile) {
	name, _ := u.prompt("profile_name_def", def)
	if name == "" {
		name = def
	}
	pr.Name, pr.Created = name, time.Now().UTC()
	u.profiles = profile.Upsert(u.profiles, pr)
	if err := profile.Save(u.profiles); err != nil {
		u.errf(err)
		return
	}
	fmt.Println(i18n.T("login_saved"))
}

func (u *UI) writeConfig(def, conf string) {
	path, ok := u.askPath("gen_output", def)
	if !ok {
		return
	}
	// 0600: the config contains the private key.
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		u.errf(err)
		return
	}
	u.lastConf = path
	fmt.Printf(i18n.T("gen_written")+"\n", path)
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, " ")
}

// --- regular WARP ---------------------------------------------------------

func (u *UI) registerConsumer() {
	fmt.Println(i18n.T("warp_registering"))
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	dev, err := warp.RegisterConsumer(ctx, u.client)
	cancel()
	if err != nil {
		u.errf(err)
		return
	}
	u.saveNew("warp-free", &profile.Profile{Device: dev})
}

func (u *UI) generateConsumer(p *profile.Profile) {
	if p.Device == nil {
		return
	}
	opts, ok := u.askOptions()
	if !ok {
		return
	}
	if opts.Endpoint, opts.Port, ok = u.askConsumerEndpoint(); !ok {
		return
	}
	conf, err := config.Render(p.Device, opts)
	if err != nil {
		u.errf(err)
		return
	}
	u.writeConfig(DefaultFileName(p.Name, opts.Format), conf)
}

// consumerHosts returns one sample address per regular WARP range (the
// 162.159.193.0/24 range belongs to Zero Trust).
func consumerHosts() []string {
	var out []string
	for _, h := range endpoints.Endpoints() {
		if !strings.HasPrefix(h, "162.159.193.") && strings.HasSuffix(h, ".1") {
			out = append(out, h)
		}
	}
	return out
}

// askConsumerEndpoint reads an optional endpoint override; Enter keeps the
// endpoint returned at registration.
func (u *UI) askConsumerEndpoint() (string, int, bool) {
	for {
		s, ok := u.prompt("warp_endpoint")
		if !ok {
			return "", 0, false
		}
		if s == "" {
			return "", 0, true
		}
		if strings.EqualFold(s, "l") {
			fmt.Println("  " + strings.Join(consumerHosts(), " "))
			fmt.Println("  " + i18n.T("warp_ports") + " " + joinInts(endpoints.OfficialPorts))
			continue
		}
		host, port, err := SplitEndpoint(s)
		if err != nil {
			u.errf(err)
			return "", 0, false
		}
		if port == 0 {
			if s, ok = u.prompt("gen_port"); !ok {
				return "", 0, false
			}
			if s != "" {
				n, err := strconv.Atoi(s)
				if err != nil || !endpoints.ValidatePort(n) {
					u.errf(errors.New(i18n.T("err_invalid_port")))
					return "", 0, false
				}
				port = n
			}
		}
		return host, port, true
	}
}

// --- WARP MASQUE ----------------------------------------------------------

func (u *UI) registerMasque() {
	fmt.Println(i18n.T("masque_registering"))
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	dev, err := masque.Register(ctx, u.client)
	cancel()
	if err != nil {
		u.errf(err)
		return
	}
	u.saveNew("masque", &profile.Profile{Masque: dev})
}

func (u *UI) generateMasque(p *profile.Profile) {
	d := p.Masque
	if d == nil {
		return
	}
	def := d.Endpoint
	if def == "" {
		def = masque.Endpoints[0]
	}
	s, ok := u.prompt("masque_server", def, strings.Join(masque.Endpoints, " "))
	if !ok {
		return
	}
	o := masque.Options{Server: def, Port: 443}
	if s != "" {
		o.Server = s
	}
	if s, ok = u.prompt("masque_port", joinInts(masque.Ports)); !ok {
		return
	}
	if s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || !slices.Contains(masque.Ports, n) {
			u.errf(errors.New(i18n.T("err_invalid_masque_port")))
			return
		}
		o.Port = n
	}
	if o.SNI, ok = u.prompt("masque_sni", masque.DefaultSNI); !ok {
		return
	}
	if o.DNS, ok = u.chooseDNS(); !ok {
		return
	}
	conf, err := masque.Render(d, o)
	if err != nil {
		u.errf(err)
		return
	}
	fmt.Println(i18n.T("masque_hint"))
	u.writeConfig(DefaultFileName(p.Name, formatMasque), conf)
}

// --- Proton VPN -----------------------------------------------------------

func protonClient() *proton.Client {
	return &proton.Client{HTTP: &http.Client{Timeout: 60 * time.Second}}
}

func (u *UI) registerProton() {
	fmt.Println(i18n.T("proton_login"))
	c := protonClient()
	ctx, cancel := context.WithTimeout(context.Background(), 3*requestTimeout)
	defer cancel()
	a, err := c.LoginGuest(ctx)
	if err != nil {
		u.errf(err)
		return
	}
	if err := a.GenerateKeys(); err != nil {
		u.errf(err)
		return
	}
	fmt.Println(i18n.T("proton_certificate"))
	if err := c.RegisterCertificate(ctx, a); err != nil {
		u.errf(err)
		return
	}
	// Cache the free servers right away: later checks (and generation, if
	// Proton gets blocked) work from this list without the API.
	fmt.Println(i18n.T("proton_fetching"))
	if servers, err := c.FetchServers(ctx, a); err != nil {
		u.errf(err)
		fmt.Println(i18n.T("proton_cache_failed"))
	} else {
		a.CacheServers(servers, time.Now())
		fmt.Printf(i18n.T("proton_cached")+"\n", len(a.Servers))
	}
	u.saveNew("proton", &profile.Profile{Proton: a})
}

func (u *UI) generateProton(p *profile.Profile) {
	a := p.Proton
	if a == nil {
		return
	}
	servers := u.protonServers(a)
	if len(servers) == 0 {
		return
	}
	srv, ok := u.pickProtonServer(servers)
	if !ok {
		return
	}
	o, ok := u.askProtonOptions()
	if !ok {
		return
	}
	conf, err := proton.Render(a, srv, o)
	if err != nil {
		u.errf(err)
		return
	}
	u.writeConfig(DefaultFileName(srv.Name, formatProton), conf)
}

// protonServers renews a certificate that is about to expire, fetches the
// free servers and caches them in the profile. When Proton is unreachable it
// falls back to the cache. nil means there is nothing to use (already
// reported to the user).
func (u *UI) protonServers(a *proton.Account) []proton.Server {
	if a == nil {
		return nil
	}
	c := protonClient()
	ctx, cancel := context.WithTimeout(context.Background(), 3*requestTimeout)
	defer cancel()
	dirty := false
	// Persistent certificates last long, but renew one that is about to expire
	// so the server keeps accepting the WireGuard key.
	if a.CertExpires != 0 && time.Unix(a.CertExpires, 0).Before(time.Now().Add(24*time.Hour)) {
		fmt.Println(i18n.T("proton_certificate"))
		// Not fatal: Proton may be blocked here while the certificate is
		// still valid, and the cached servers below still work.
		if _, err := c.WithAuth(ctx, a, func() error { return c.RegisterCertificate(ctx, a) }); err != nil {
			u.errf(err)
		} else {
			dirty = true
		}
	}
	fmt.Println(i18n.T("proton_fetching"))
	var servers []proton.Server
	refreshed, err := c.WithAuth(ctx, a, func() (e error) { servers, e = c.FetchServers(ctx, a); return })
	if err == nil {
		a.CacheServers(servers, time.Now())
		dirty = true
	}
	if refreshed || dirty {
		u.saveProfiles() // new tokens, certificate expiry or server cache
	}
	if err != nil {
		u.errf(err)
		var ae *proton.APIError
		if errors.As(err, &ae) && ae.Unauthorized() {
			fmt.Println(i18n.T("proton_relogin"))
		}
		if len(a.Servers) == 0 {
			return nil
		}
		fmt.Printf(i18n.T("proton_cache_used")+"\n", len(a.Servers), a.CachedAt().Format("2006-01-02 15:04"))
		servers = a.Servers
	}
	if len(servers) == 0 {
		fmt.Println(i18n.T("proton_no_servers"))
		return nil
	}
	return servers
}

func (u *UI) saveProfiles() {
	if err := profile.Save(u.profiles); err != nil {
		u.errf(err)
	}
}

func (u *UI) pickProtonServer(servers []proton.Server) (proton.Server, bool) {
	groups := proton.ByCountry(servers)
	fmt.Println(i18n.T("proton_countries"))
	for i, g := range groups {
		fmt.Printf("   %2d. %-3s %-16s %d\n", i+1, g.Code, g.Fastest.Name, len(g.Servers))
	}
	s, ok := u.prompt("proton_select_country")
	if !ok {
		return proton.Server{}, false
	}
	if s == "" {
		best, _ := proton.Fastest(servers)
		return best, true
	}
	gi := -1
	if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(groups) {
		gi = n - 1
	} else {
		for i, g := range groups {
			if strings.EqualFold(g.Code, s) {
				gi = i
			}
		}
	}
	if gi < 0 {
		fmt.Println(i18n.T("choose_invalid"))
		return proton.Server{}, false
	}
	g := groups[gi]
	for i, sv := range g.Servers {
		fmt.Printf("   %2d. %-16s %-18s %3.0f%%\n", i+1, sv.Name, sv.City, sv.Load)
	}
	if s, ok = u.prompt("proton_select_server", g.Fastest.Name); !ok {
		return proton.Server{}, false
	}
	if s == "" {
		return g.Fastest, true
	}
	n, valid := readChoice(s, 1, len(g.Servers))
	if !valid {
		fmt.Println(i18n.T("choose_invalid"))
		return proton.Server{}, false
	}
	return g.Servers[n-1], true
}

func (u *UI) askProtonOptions() (proton.Options, bool) {
	var o proton.Options
	def := slices.Index(proton.Presets, proton.DefaultPreset) + 1
	for i, id := range proton.Presets {
		fmt.Printf("   %d. %s\n", i+1, i18n.T("proton_preset_"+id))
	}
	s, ok := u.prompt("proton_select_preset", def)
	if !ok {
		return o, false
	}
	n, valid := readChoice(s, def, len(proton.Presets))
	if !valid {
		fmt.Println(i18n.T("choose_invalid"))
		return o, false
	}
	o.Preset = proton.Presets[n-1]
	if s, ok = u.prompt("proton_port", joinInts(proton.Ports), proton.DefaultPort); !ok {
		return o, false
	}
	if s != "" {
		p, err := strconv.Atoi(s)
		if err != nil || !slices.Contains(proton.Ports, p) {
			u.errf(errors.New(i18n.T("err_invalid_proton_port")))
			return o, false
		}
		o.Port = p
	}
	fmt.Println("  " + i18n.T("proton_dns_list"))
	if s, ok = u.prompt("proton_select_dns"); !ok {
		return o, false
	}
	if n, valid = readChoice(s, 1, 2); !valid {
		fmt.Println(i18n.T("choose_invalid"))
		return o, false
	}
	if n == 2 {
		if o.DNS, ok = u.chooseDNS(); !ok {
			return o, false
		}
	}
	return o, true
}
