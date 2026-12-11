package proton

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestWireGuardKey(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	if got, want := WireGuardKey(seed), "OJTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8="; got != want {
		t.Fatalf("WireGuardKey = %s, want %s", got, want)
	}
}

func TestJavaStringHashCode(t *testing.T) {
	if got := JavaStringHashCode("12345:pixel6"); got != -1726358633 {
		t.Fatalf("hash = %d", got)
	}
}

func TestI1Presets(t *testing.T) {
	p := I1Presets()
	if len(p) != 5 || !strings.HasPrefix(p[0], "<b 0xce000000010897a2") || !strings.HasSuffix(p[4], ">") {
		t.Fatalf("unexpected presets: %d", len(p))
	}
}

type fakeProton struct {
	mu        sync.Mutex
	sessions  int
	agents    map[string]bool
	refreshed bool
}

func (f *fakeProton) reply(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeProton) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if r.Header.Get("x-pm-appversion") != "android-vpn@"+AppVersion+"-dev+play" || r.Header.Get("x-pm-apiversion") != "4" {
		f.reply(w, 400, map[string]any{"Code": 2000, "Error": "headers"})
		return
	}
	bearer := r.Header.Get("Authorization")
	uid := r.Header.Get("x-pm-uid")
	ok := map[string]any{"Code": 1000}
	switch r.URL.Path {
	case "/auth/v4/sessions":
		f.sessions++
		f.agents[r.Header.Get("User-Agent")] = true
		ch, _ := body["Payload"].(map[string]any)[challengeID].(map[string]any)
		if _, isNum := ch["deviceName"].(float64); !isNum || ch["type"] != frameType {
			f.reply(w, 400, map[string]any{"Code": 2001, "Error": "challenge"})
			return
		}
		if f.sessions == 1 {
			f.reply(w, 422, map[string]any{"Code": CodeHumanVerification, "Error": "captcha"})
			return
		}
		ok["UID"], ok["AccessToken"], ok["RefreshToken"] = "uid1", "anon", "r0"
	case "/auth/v4/credentialless":
		if bearer != "Bearer anon" || uid != "uid1" {
			f.reply(w, 401, map[string]any{"Code": 401, "Error": "auth"})
			return
		}
		ok["UID"], ok["AccessToken"], ok["RefreshToken"] = "uid2", "acc", "r1"
	case "/vpn/v1/certificate":
		pem, _ := body["ClientPublicKey"].(string)
		if bearer != "Bearer acc" || body["Mode"] != "persistent" || !strings.HasPrefix(pem, "-----BEGIN PUBLIC KEY-----") {
			f.reply(w, 400, map[string]any{"Code": 2001, "Error": "cert"})
			return
		}
		ok["ExpirationTime"] = 2000000000
	case "/auth/v4/refresh":
		if bearer != "" || uid != "uid2" || body["RefreshToken"] != "r1" || body["GrantType"] != "refresh_token" {
			f.reply(w, 400, map[string]any{"Code": 2001, "Error": "refresh"})
			return
		}
		f.refreshed = true
		ok["AccessToken"], ok["RefreshToken"] = "acc2", "r2"
	case "/vpn/v2/logicals", "/vpn/v1/loads", "/vpn/v2":
		if bearer != "Bearer acc2" {
			f.reply(w, 401, map[string]any{"Code": 401, "Error": "expired"})
			return
		}
		switch r.URL.Path {
		case "/vpn/v2/logicals":
			if r.URL.Query().Get("WithEntriesForProtocols") != "wireguard" {
				f.reply(w, 400, map[string]any{"Code": 2001})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, logicalsJSON)
			return
		case "/vpn/v1/loads":
			ok["LogicalServers"] = []map[string]any{{"ID": "nl1", "Load": 10, "Score": 2}}
		default:
			ok["VPN"] = map[string]any{"MaxTier": 0}
		}
	default:
		f.reply(w, 404, map[string]any{"Code": 2501})
		return
	}
	f.reply(w, 200, ok)
}

const key = "Q8Bqwa5EuwYKb04Eg0Dmgu2F6NAHi4zNSfu3lQ0Y7G4="

var logicalsJSON = `{"Code":1000,"LogicalServers":[
{"ID":"nl1","Name":"NL-FREE#1","ExitCountry":"NL","Tier":0,"Status":1,"Load":50,"Score":3,"Servers":[{"EntryIP":"10.0.0.1","X25519PublicKey":"` + key + `","Status":1}]},
{"ID":"nl2","Name":"NL-FREE#2","ExitCountry":"NL","Tier":0,"Status":1,"Load":20,"Score":1.5,"Servers":[{"EntryIP":"10.0.0.2","X25519PublicKey":"` + key + `","Status":1}]},
{"ID":"ch1","Name":"CH#1","ExitCountry":"CH","Tier":2,"Status":1,"Servers":[{"EntryIP":"10.0.0.3","X25519PublicKey":"` + key + `","Status":1}]},
{"ID":"de1","Name":"DE#1","ExitCountry":"DE","Tier":0,"Status":0,"Servers":[{"EntryIP":"10.0.0.4","X25519PublicKey":"` + key + `","Status":1}]},
{"ID":"us1","Name":"US#1","ExitCountry":"US","Tier":0,"Status":1,"Servers":[{"EntryIP":"10.0.0.5","Status":1}]},
{"ID":"jp1","Name":"JP-FREE#1","ExitCountry":"JP","Tier":0,"Status":1,"Load":70,"Score":0.5,"Servers":[{"EntryIP":"10.0.0.6","X25519PublicKey":"` + key + `","Status":0},{"EntryIP":"10.0.0.7","X25519PublicKey":"` + key + `","Status":1}]}
]}`

func TestGuestFlow(t *testing.T) {
	f := &fakeProton{agents: map[string]bool{}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Base: srv.URL}
	ctx := context.Background()

	a, err := c.LoginGuest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a.UID != "uid2" || a.AccessToken != "acc" || a.RefreshToken != "r1" || a.Seed == "" {
		t.Fatalf("account = %+v", a)
	}
	if len(f.agents) != 2 {
		t.Fatalf("expected a profile rotation after the captcha, got %d user agents", len(f.agents))
	}
	if err := a.GenerateKeys(); err != nil {
		t.Fatal(err)
	}
	if err := c.RegisterCertificate(ctx, a); err != nil || a.CertExpires != 2000000000 {
		t.Fatalf("certificate: %v %d", err, a.CertExpires)
	}

	var servers []Server
	refreshed, err := c.WithAuth(ctx, a, func() (e error) { servers, e = c.FetchServers(ctx, a); return })
	if err != nil || !refreshed || !f.refreshed || a.AccessToken != "acc2" || a.RefreshToken != "r2" {
		t.Fatalf("WithAuth: %v refreshed=%v token=%s", err, refreshed, a.AccessToken)
	}
	var names []string
	for _, s := range servers {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, ","); got != "JP-FREE#1,NL-FREE#1,NL-FREE#2" {
		t.Fatalf("servers = %s", got)
	}
	if servers[0].EntryIP != "10.0.0.7" || servers[1].Load != 10 || servers[1].Score != 2 {
		t.Fatalf("server details = %+v", servers[:2])
	}
	if best, _ := Fastest(servers); best.ID != "jp1" {
		t.Fatalf("fastest = %s", best.ID)
	}
	groups := ByCountry(servers)
	if len(groups) != 2 || groups[0].Code != "JP" || groups[1].Fastest.ID != "nl2" {
		t.Fatalf("groups = %+v", groups)
	}

	conf, err := Render(a, servers[0], Options{Preset: PresetLow, I1: 1, Port: 443, IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"PrivateKey = " + a.PrivateKey, "Address = 10.2.0.2/32, 2a07:b944::2:2/128",
		"DNS = 10.2.0.1, 2a07:b944::2:1", "MTU = 1280", "Jc = 3\nJmin = 1\nJmax = 3\nS1 = 0",
		"H4 = 4\nI1 = <b 0xce", "PublicKey = " + key, "Endpoint = 10.0.0.7:443",
		"AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q:\n%s", want, conf)
		}
	}
	plain, err := Render(a, servers[0], Options{Preset: PresetNone, DNS: []string{"1.1.1.1"}, NoLAN: true})
	if err != nil || strings.Contains(plain, "\nJc = ") || !strings.Contains(plain, "Endpoint = 10.0.0.7:51820") ||
		!strings.Contains(plain, "DNS = 1.1.1.1\n") || !strings.Contains(plain, "AllowedIPs = 1.0.0.0/8,") {
		t.Fatalf("plain config: %v\n%s", err, plain)
	}
	if high, _ := Render(a, servers[0], Options{Preset: PresetHigh, I1: 2}); !strings.Contains(high, "Jc = 20\nJmin = 400\nJmax = 800") {
		t.Fatalf("high preset:\n%s", high)
	}
	for _, o := range []Options{{Port: 2408}, {Preset: "warp"}, {I1: 9}, {DNS: []string{"x\ny"}}} {
		if _, err := Render(a, servers[0], o); err == nil {
			t.Errorf("Render(%+v) accepted invalid options", o)
		}
	}
}

func TestVerificationExhausted(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		_, _ = io.WriteString(w, `{"Code":9001,"Error":"captcha"}`)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Base: srv.URL}
	if _, err := c.LoginGuest(context.Background()); err != ErrVerificationExhausted {
		t.Fatalf("err = %v", err)
	}
}
