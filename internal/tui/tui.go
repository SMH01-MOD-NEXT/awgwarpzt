// Package tui implements the interactive menu-driven command line interface.
package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/auth"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/bulk"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/dns"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/export"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/profile"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

const requestTimeout = 60 * time.Second

// UI is the interactive CLI state.
type UI struct {
	in       *bufio.Scanner
	profiles []*profile.Profile
	client   *http.Client
	lastConf string // last config written in this session, default for the checker
}

// New creates the UI and loads saved profiles.
func New() *UI {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // JWTs can be long
	u := &UI{in: sc, client: &http.Client{Timeout: 30 * time.Second}}
	ps, err := profile.Load()
	if err != nil {
		u.errf(err)
	}
	u.profiles = ps
	return u
}

// Run shows the main menu until the user exits or stdin closes.
func (u *UI) Run() {
	items := []struct {
		key string
		fn  func()
	}{
		{"menu_login", u.login}, {"menu_jwt", u.jwt}, {"menu_warp", u.registerConsumer},
		{"menu_masque", u.registerMasque}, {"menu_proton", u.registerProton},
		{"menu_profiles", u.manageProfiles}, {"menu_generate", u.generate},
		{"menu_export", u.exportZip}, {"menu_check", u.checkConfig},
		{"menu_check_batch", u.checkBatch}, {"menu_lang", u.language},
	}
	for {
		fmt.Println()
		fmt.Println(i18n.T("app_title"))
		for i, k := range items {
			fmt.Printf("  %d. %s\n", i+1, i18n.T(k.key))
		}
		fmt.Printf("  0. %s\n", i18n.T("menu_exit"))
		choice, ok := u.prompt("menu_prompt")
		if !ok {
			fmt.Println()
			fmt.Println(i18n.T("bye"))
			return
		}
		if n, err := strconv.Atoi(choice); err == nil && n >= 1 && n <= len(items) {
			items[n-1].fn()
			continue
		}
		switch choice {
		case "0", "q":
			fmt.Println(i18n.T("bye"))
			return
		default:
			fmt.Println(i18n.T("choose_invalid"))
		}
	}
}

func (u *UI) readLine() (string, bool) {
	if !u.in.Scan() {
		return "", false
	}
	return strings.TrimSpace(u.in.Text()), true
}

func (u *UI) prompt(key string, args ...any) (string, bool) {
	if len(args) > 0 {
		fmt.Printf(i18n.T(key)+" ", args...)
	} else {
		fmt.Print(i18n.T(key) + " ")
	}
	return u.readLine()
}

func (u *UI) errf(err error) {
	fmt.Fprintln(os.Stderr, i18n.T("error_prefix"), err)
}

func (u *UI) login() {
	team, ok := u.prompt("login_team")
	if !ok || team == "" {
		return
	}
	email, ok := u.prompt("login_email")
	if !ok || email == "" {
		return
	}
	fmt.Println(i18n.T("login_sending"))
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	sess, err := auth.Start(ctx, team, email)
	cancel()
	if err != nil {
		u.errf(err)
		return
	}
	code, ok := u.prompt("login_code")
	if !ok || code == "" {
		return
	}
	ctx, cancel = context.WithTimeout(context.Background(), requestTimeout)
	token, err := sess.Complete(ctx, code)
	cancel()
	if err != nil {
		u.errf(err)
		return
	}
	_, host, _ := auth.ParsePortal(team)
	u.registerAndSave(token, host, email)
}

func (u *UI) jwt() {
	in, ok := u.prompt("jwt_prompt")
	if !ok || in == "" {
		return
	}
	token, err := auth.ExtractToken(in)
	if err != nil {
		u.errf(err)
		return
	}
	u.registerAndSave(token, "", "")
}

// registerAndSave enrolls a device with the JWT and stores it. The JWT itself
// is single-use and short-lived, so it is intentionally not persisted.
func (u *UI) registerAndSave(token, team, email string) {
	fmt.Println(i18n.T("login_registering"))
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	dev, err := warp.Register(ctx, u.client, token)
	cancel()
	if err != nil {
		u.errf(err)
		return
	}
	name, _ := u.prompt("profile_name")
	if name == "" {
		name = "warp"
	}
	u.profiles = profile.Upsert(u.profiles, &profile.Profile{
		Name: name, Team: team, Email: email, Device: dev, Created: time.Now().UTC(),
	})
	if err := profile.Save(u.profiles); err != nil {
		u.errf(err)
		return
	}
	fmt.Println(i18n.T("login_saved"))
}

func (u *UI) listProfiles() bool {
	if len(u.profiles) == 0 {
		fmt.Println(i18n.T("no_profiles"))
		return false
	}
	fmt.Println(i18n.T("profiles_header"))
	for i, p := range u.profiles {
		label := p.Name
		if p.Email != "" {
			label += " <" + p.Email + ">"
		}
		if p.Team != "" {
			label += " @ " + p.Team
		}
		addr := "[" + i18n.T("kind_"+p.Kind()) + "] " + profileAddress(p)
		fmt.Printf("  %d. %s  %s\n", i+1, label, addr)
	}
	return true
}

func (u *UI) pick(key string) (int, bool) {
	s, ok := u.prompt(key)
	if !ok || s == "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > len(u.profiles) {
		fmt.Println(i18n.T("choose_invalid"))
		return 0, false
	}
	return n - 1, true
}

func (u *UI) manageProfiles() {
	if !u.listProfiles() {
		return
	}
	idx, ok := u.pick("confirm_delete")
	if !ok {
		return
	}
	u.profiles = profile.Delete(u.profiles, u.profiles[idx].Name)
	if err := profile.Save(u.profiles); err != nil {
		u.errf(err)
		return
	}
	fmt.Println(i18n.T("profile_deleted"))
}

func (u *UI) selectProfile() *profile.Profile {
	if !u.listProfiles() {
		return nil
	}
	idx, ok := u.pick("select_profile")
	if !ok {
		return nil
	}
	return u.profiles[idx]
}

func readChoice(s string, def, max int) (int, bool) {
	if s == "" {
		return def, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > max {
		return 0, false
	}
	return n, true
}

func (u *UI) generate() {
	p := u.selectProfile()
	if p == nil {
		return
	}
	switch p.Kind() {
	case profile.KindWarp:
		u.generateConsumer(p)
		return
	case profile.KindMasque:
		u.generateMasque(p)
		return
	case profile.KindProton:
		u.generateProton(p)
		return
	}
	if p.Device == nil {
		return
	}
	opts, ok := u.askOptions()
	if !ok {
		return
	}
	if opts.Endpoint, opts.Port, ok = u.askEndpoint(); !ok {
		return
	}
	conf, err := config.Render(p.Device, opts)
	if err != nil {
		u.errf(err)
		return
	}
	path, ok := u.askPath("gen_output", DefaultFileName(p.Name, opts.Format))
	if !ok {
		return
	}
	// 0600: the config contains the WireGuard private key.
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		u.errf(err)
		return
	}
	u.lastConf = path
	fmt.Printf(i18n.T("gen_written")+"\n", path)
}

// exportZip writes one config per endpoint (WARP, Zero Trust) or per server
// (Proton) into a ZIP so the user can try each one on the target device and
// drop the dead ones.
func (u *UI) exportZip() {
	p := u.selectProfile()
	if p == nil {
		return
	}
	var es []export.Entry
	var def string
	var err error
	switch p.Kind() {
	case profile.KindZT:
		es, def, err = u.exportZT(p)
	case profile.KindWarp:
		es, def, err = u.exportWarp(p)
	case profile.KindProton:
		es, def, err = u.exportProton(p)
	default:
		fmt.Println(i18n.T("export_masque"))
		return
	}
	if err != nil {
		u.errf(err)
		return
	}
	if len(es) == 0 {
		return // cancelled or already reported
	}
	path, ok := u.askPath("export_output", def)
	if !ok {
		return
	}
	// 0600: every config inside contains the WireGuard private key.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		u.errf(err)
		return
	}
	count, err := export.Write(f, es, time.Now())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		u.errf(err)
		return
	}
	fmt.Printf(i18n.T("export_written")+"\n", count, path)
}

// pickSet prints a numbered set list and reads the choice (Enter = 1).
func (u *UI) pickSet(list string, n int) (int, bool) {
	fmt.Println("  " + list)
	s, ok := u.prompt("export_select_set")
	if !ok {
		return 0, false
	}
	c, valid := readChoice(s, 1, n)
	if !valid {
		fmt.Println(i18n.T("choose_invalid"))
		return 0, false
	}
	return c, true
}

func zipName(name, format, suffix string) string {
	return strings.TrimSuffix(DefaultFileName(name, format), ".conf") + suffix
}

func (u *UI) exportZT(p *profile.Profile) ([]export.Entry, string, error) {
	sets := [][]endpoints.Candidate{endpoints.ZTVerified(), endpoints.ZTCandidates(true), endpoints.ZTCandidates(false)}
	n, ok := u.pickSet(fmt.Sprintf(i18n.T("export_set_list"), len(sets[0]), len(sets[1]), len(sets[2])), len(sets))
	if !ok {
		return nil, "", nil
	}
	opts, ok := u.askOptions()
	if !ok {
		return nil, "", nil
	}
	es, err := export.ZTEntries(p.Device, opts, sets[n-1])
	return es, zipName(p.Name, opts.Format, "-endpoints.zip"), err
}

func (u *UI) exportWarp(p *profile.Profile) ([]export.Entry, string, error) {
	sets := []string{bulk.SetSample, bulk.SetAll}
	ports := endpoints.OfficialPorts
	list := fmt.Sprintf(i18n.T("export_warp_set_list"), 1+len(bulk.WarpHosts(sets[0]))*len(ports),
		1+len(bulk.WarpHosts(sets[1]))*len(ports), joinInts(ports))
	n, ok := u.pickSet(list, len(sets))
	if !ok {
		return nil, "", nil
	}
	opts, ok := u.askOptions()
	if !ok {
		return nil, "", nil
	}
	es, err := export.WarpEntries(p.Device, opts, bulk.WarpHosts(sets[n-1]), ports)
	return es, zipName(p.Name, opts.Format, "-endpoints.zip"), err
}

func (u *UI) exportProton(p *profile.Profile) ([]export.Entry, string, error) {
	servers := u.protonServers(p.Proton)
	if len(servers) == 0 {
		return nil, "", nil
	}
	c, ok := u.prompt("batch_proton_country")
	if !ok {
		return nil, "", nil
	}
	servers = filterCountries(servers, c)
	if len(servers) == 0 {
		fmt.Println(i18n.T("proton_no_servers"))
		return nil, "", nil
	}
	o, ok := u.askProtonOptions()
	if !ok {
		return nil, "", nil
	}
	es, skipped, err := export.ProtonEntries(p.Proton, servers, o)
	if skipped > 0 && err == nil {
		fmt.Printf(i18n.T("export_proton_skipped")+"\n", skipped)
	}
	return es, zipName(p.Name, formatProton, "-servers.zip"), err
}

// filterCountries keeps the servers whose exit country is in the
// comma-separated list of ISO codes; an empty list keeps all.
func filterCountries(servers []proton.Server, list string) []proton.Server {
	var want []string
	for _, c := range strings.Split(list, ",") {
		if c = strings.TrimSpace(c); c != "" {
			want = append(want, strings.ToUpper(c))
		}
	}
	if len(want) == 0 {
		return servers
	}
	var out []proton.Server
	for _, s := range servers {
		if slices.Contains(want, strings.ToUpper(s.ExitCountry)) {
			out = append(out, s)
		}
	}
	return out
}

// askOptions asks for the output format, masking variant and DNS servers.
func (u *UI) askOptions() (config.Options, bool) {
	formats := []string{config.FormatAmneziaWG, config.FormatWireSock, config.FormatWireGuard}
	for i, f := range formats {
		fmt.Printf("  %d. %s\n", i+1, f)
	}
	s, ok := u.prompt("gen_select_format")
	if !ok {
		return config.Options{}, false
	}
	fi, valid := readChoice(s, 1, len(formats))
	if !valid {
		fmt.Println(i18n.T("choose_invalid"))
		return config.Options{}, false
	}
	opts := config.Options{Format: formats[fi-1], Variant: 2}
	if opts.Format == config.FormatAmneziaWG {
		fmt.Println("  " + i18n.T("gen_variant_list"))
		if s, ok = u.prompt("gen_select_variant"); !ok {
			return opts, false
		}
		if opts.Variant, valid = readChoice(s, 2, 3); !valid {
			fmt.Println(i18n.T("choose_invalid"))
			return opts, false
		}
	}
	if opts.DNS, ok = u.chooseDNS(); !ok {
		return opts, false
	}
	return opts, true
}

// askEndpoint reads an optional endpoint override as host or host:port.
// Enter picks the best verified endpoint, "l" lists them, "r" keeps the
// endpoint stored at registration.
func (u *UI) askEndpoint() (string, int, bool) {
	for {
		s, ok := u.prompt("gen_endpoint")
		if !ok {
			return "", 0, false
		}
		if strings.EqualFold(s, "l") {
			printVerified()
			continue
		}
		if s == "" {
			// Default: the best endpoint of the verified set.
			best := endpoints.ZTVerified()[0]
			return best.Host, best.Port, true
		}
		if strings.EqualFold(s, "r") {
			return "", 0, true // keep the endpoint stored at registration
		}
		host, port, err := SplitEndpoint(s)
		if err != nil {
			u.errf(err)
			return "", 0, false
		}
		if port != 0 {
			return host, port, true
		}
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
		return host, port, true
	}
}

// SplitEndpoint splits "a.b.c.d:port" or "[v6]:port" into host and port.
// Inputs without a port are returned unchanged with port 0.
func SplitEndpoint(s string) (string, int, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0, nil
	}
	if strings.HasPrefix(s, "[") {
		if s[i-1] != ']' {
			return s, 0, nil
		}
	} else if strings.Count(s, ":") > 1 {
		return s, 0, nil // bare IPv6 address
	}
	n, err := strconv.Atoi(s[i+1:])
	if err != nil || !endpoints.ValidatePort(n) {
		return "", 0, errors.New(i18n.T("err_invalid_port"))
	}
	return s[:i], n, nil
}

// printVerified lists the verified endpoints, best latency first, grouping
// ports of the same IP on one line.
func printVerified() {
	fmt.Printf(i18n.T("endpoints_verified_header")+"\n", endpoints.ZTVerifiedAt)
	var order []string
	ports := map[string][]string{}
	for _, c := range endpoints.ZTVerified() {
		if _, seen := ports[c.Host]; !seen {
			order = append(order, c.Host)
		}
		ports[c.Host] = append(ports[c.Host], strconv.Itoa(c.Port))
	}
	for _, h := range order {
		fmt.Printf("  %-16s %s\n", h, strings.Join(ports[h], " "))
	}
}

// askPath prompts for an output path with a default and expands "~/".
func (u *UI) askPath(key, def string) (string, bool) {
	s, ok := u.prompt(key, def)
	if !ok {
		return "", false
	}
	if s == "" {
		s = def
	}
	if strings.HasPrefix(s, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			s = filepath.Join(home, s[2:])
		}
	}
	return s, true
}

// chooseDNS shows the DNS presets grouped by purpose and returns the chosen
// servers. The last entry lets the user type their own addresses.
func (u *UI) chooseDNS() ([]string, bool) {
	defIdx := 1
	var group dns.Group
	for i, p := range dns.Presets {
		if p.Group != group {
			group = p.Group
			fmt.Println("  " + i18n.T("dns_group_"+string(group)))
		}
		if p.ID == dns.Default {
			defIdx = i + 1
		}
		fmt.Printf("   %2d. %-26s %s\n", i+1, p.Name, i18n.T("dns_purpose_"+p.ID))
	}
	custom := len(dns.Presets) + 1
	fmt.Printf("   %2d. %s\n", custom, i18n.T("dns_custom"))
	s, ok := u.prompt("gen_select_dns", defIdx)
	if !ok {
		return nil, false
	}
	n, valid := readChoice(s, defIdx, custom)
	if !valid {
		fmt.Println(i18n.T("choose_invalid"))
		return nil, false
	}
	if n < custom {
		return dns.Presets[n-1].Servers, true
	}
	if s, ok = u.prompt("gen_dns_custom"); !ok {
		return nil, false
	}
	servers, err := dns.ParseList(s)
	if err != nil {
		u.errf(err)
		return nil, false
	}
	return servers, true
}

func (u *UI) language() {
	fmt.Println(i18n.T("lang_available"), strings.Join(i18n.Available(), ", "))
	s, ok := u.prompt("lang_prompt")
	if !ok || s == "" {
		return
	}
	i18n.SetLang(s)
	fmt.Println(i18n.T("lang_set"))
}

// DefaultFileName builds a safe config file name. The stem stays within 15
// characters because awg-quick/wg-quick use it as the Linux interface name.
func DefaultFileName(name, format string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	stem := b.String()
	if stem == "" {
		stem = "warp"
	}
	if len(stem) > 11 {
		stem = stem[:11]
	}
	short := map[string]string{
		config.FormatAmneziaWG: "awg",
		config.FormatWireSock:  "ws",
		config.FormatWireGuard: "wg",
		formatMasque:           "msq",
		formatProton:           "pvpn",
	}[format]
	if short == "" {
		short = "wg"
	}
	if format == formatMasque {
		return stem + "-" + short + ".yaml"
	}
	return stem + "-" + short + ".conf"
}
