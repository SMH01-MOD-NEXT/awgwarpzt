package bulk

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/masque"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/profile"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

func key(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return proton.WireGuardKey(b) // any clamped 32-byte key
}

func TestFromProfiles(t *testing.T) {
	zt := &profile.Profile{Name: "zt1", Device: &warp.Device{PrivateKey: key(t), PublicKey: key(t),
		AddressV4: "172.16.0.2", AddressV6: "2606:4700:110:8000::2", Endpoint: "162.159.193.4:2408"}}
	wp := &profile.Profile{Name: "free", Device: &warp.Device{PrivateKey: key(t), PublicKey: key(t),
		AddressV4: "172.16.0.2", Endpoint: "162.159.192.1:2408", Consumer: true}}
	mq := &profile.Profile{Name: "mq", Masque: &masque.Device{PrivateKey: "k"}}
	pr := &profile.Profile{Name: "pr", Proton: &proton.Account{UID: "u"}}
	ps := []*profile.Profile{zt, wp, mq, pr}

	res, err := FromProfiles(ps, Options{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wantWarp := 1 + len(WarpHosts(SetSample))*4
	wantZT := len(ZTEndpoints(SetVerified))
	var nw, nz int
	for _, it := range res.Items {
		if it.Err != nil {
			t.Fatalf("%s: %v", it.Name, it.Err)
		}
		switch it.Group {
		case GroupWarp:
			nw++
		case GroupZT:
			nz++
		default:
			t.Fatalf("unexpected group %s", it.Group)
		}
		if ep := it.Name[strings.LastIndex(it.Name, " ")+1:]; it.Conf.Endpoint != ep {
			t.Errorf("%s: endpoint %s", it.Name, it.Conf.Endpoint)
		}
		if len(it.Conf.AWG) == 0 {
			t.Errorf("%s: no AmneziaWG params", it.Name)
		}
	}
	if nw != wantWarp || nz != wantZT {
		t.Errorf("warp %d (want %d), zt %d (want %d)", nw, wantWarp, nz, wantZT)
	}
	if len(res.Skipped) != 1 || res.Skipped[0] != "mq" {
		t.Errorf("skipped %v", res.Skipped)
	}

	res, err = FromProfiles(ps, Options{Kinds: []string{GroupZT}, ZTSet: SetAll, Format: "wireguard"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != len(ZTEndpoints(SetAll)) || len(res.Items[0].Conf.AWG) != 0 {
		t.Errorf("zt all wireguard: %d items, awg %v", len(res.Items), res.Items[0].Conf.AWG)
	}
	if len(WarpHosts(SetAll)) <= len(WarpHosts(SetSample)) {
		t.Error("warp all set is not larger than sample")
	}
	for _, h := range WarpHosts(SetAll) {
		if strings.HasPrefix(h, "162.159.193.") {
			t.Fatalf("Zero Trust range in WARP hosts: %s", h)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, o := range []Options{{Kinds: []string{"masque"}}, {WarpSet: "x"}, {ZTSet: "x"}} {
		if err := o.Validate(); !errors.Is(err, ErrBadSet) {
			t.Errorf("%+v: %v", o, err)
		}
	}
	if err := (Options{Format: "wiresock"}).Validate(); !errors.Is(err, ErrBadFormat) {
		t.Errorf("wiresock: %v", err)
	}
}

func TestFromPaths(t *testing.T) {
	dir := t.TempDir()
	conf := "[Interface]\nPrivateKey = " + key(t) + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + key(t) + "\nEndpoint = 127.0.0.1:51820\n"
	files := map[string]string{
		"a.conf":   conf,
		"b.conf":   "proxies:\n  - name: warp\n    type: masque\n",
		"c.txt":    "ignored",
		"bad.conf": "[Interface]\nPrivateKey = nope\n",
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	items, skipped, err := FromPaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Name != "a.conf" || items[0].Err != nil || items[1].Name != "bad.conf" || items[1].Err == nil {
		t.Errorf("items %+v", items)
	}
	if len(skipped) != 1 || filepath.Base(skipped[0]) != "b.conf" {
		t.Errorf("skipped %v", skipped)
	}
	if _, _, err := FromPaths([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Error("missing path accepted")
	}
	_ = base64.StdEncoding
}

func TestFromProfilesProtonCache(t *testing.T) {
	now := time.Now()
	srv := func(name, cc string) proton.Server {
		return proton.Server{ID: name, Name: name, ExitCountry: cc, City: "C", EntryIP: "185.107.56.10", PublicKey: key(t)}
	}
	a := &proton.Account{UID: "u", PrivateKey: key(t), CertExpires: now.Add(-time.Hour).Unix()}
	a.CacheServers([]proton.Server{srv("NL-FREE#1", "NL"), srv("DE-FREE#1", "DE"), srv("JP-FREE#1", "JP")}, now)
	empty := &proton.Account{UID: "v", PrivateKey: key(t)}
	ps := []*profile.Profile{{Name: "pr", Proton: a}, {Name: "new", Proton: empty}}

	o := Options{Kinds: []string{GroupProton}, ProtonPreset: proton.DefaultPreset, ProtonPort: proton.DefaultPort, ProtonCountry: "nl, de"}
	res, err := FromProfiles(ps, o, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 2 {
		t.Fatalf("%d items, want 2 (NL + DE)", len(res.Items))
	}
	for _, it := range res.Items {
		if it.Err != nil || it.Group != GroupProton {
			t.Errorf("%s: group %s, err %v", it.Name, it.Group, it.Err)
		}
	}
	if len(res.Proton) != 2 {
		t.Fatalf("proton cache info %+v", res.Proton)
	}
	if c := res.Proton[0]; c.Profile != "pr" || c.Servers != 2 || c.Fetched.IsZero() || !c.CertExpired {
		t.Errorf("pr cache info %+v", c)
	}
	if c := res.Proton[1]; c.Profile != "new" || c.Servers != 0 || !c.Fetched.IsZero() || c.CertExpired {
		t.Errorf("new cache info %+v", c)
	}
}
