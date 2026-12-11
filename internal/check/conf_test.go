package check

import (
	"strings"
	"testing"
)

const sampleConf = `[Interface]
PrivateKey = OJTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8=
Address = 172.16.0.2/32, 2606:4700:110:8f0a::2/128
DNS = 1.1.1.1, 2606:4700:4700::1111, example.lan
MTU = 1280
Jc = 6
Jmin = 10
Jmax = 50
S1 = 0
S2 = 0
S3 = 0
S4 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc0ff>
ProcessFilter = foo.exe

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 162.159.192.1:2408
PersistentKeepalive = 25
`

func TestParseConf(t *testing.T) {
	c, err := ParseConf(strings.NewReader(sampleConf))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Addresses) != 2 || len(c.DNS) != 2 || c.MTU != 1280 || c.Keepalive != 25 {
		t.Fatalf("unexpected conf: %+v", c)
	}
	if len(c.Ignored) != 1 || c.Ignored[0] != "processfilter" {
		t.Fatalf("ignored = %v", c.Ignored)
	}
	ep, err := ResolveEndpoint(t.Context(), c.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	u := c.UAPI(ep)
	for _, want := range []string{
		"private_key=3894eea4", "jc=6\n", "jmax=50\n", "s1=0\n", "h4=4\n", "i1=<b 0xc0ff>\n",
		"public_key=6e65ce0b", "endpoint=162.159.192.1:2408\n",
		"persistent_keepalive_interval=25\n", "allowed_ip=0.0.0.0/0\n", "allowed_ip=::/0\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("UAPI lacks %q:\n%s", want, u)
		}
	}
	if strings.Contains(u, "s3=") || strings.Contains(u, "s4=") {
		t.Error("S3/S4 must not reach amneziawg-go v1.0.4")
	}
	if strings.Index(u, "private_key") > strings.Index(u, "public_key") {
		t.Error("device keys must precede the peer section")
	}
}

func TestParseConfErrors(t *testing.T) {
	for name, body := range map[string]string{
		"no key":     "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = 1.2.3.4:1\n",
		"bad key":    strings.Replace(sampleConf, "OJTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8=", "abc", 1),
		"s3":         strings.Replace(sampleConf, "S3 = 0", "S3 = 10", 1),
		"two peers":  sampleConf + "[Peer]\nPublicKey = x\n",
		"no section": "Address = 10.0.0.2/32\n",
		"mtu":        strings.Replace(sampleConf, "MTU = 1280", "MTU = 10", 1),
	} {
		if _, err := ParseConf(strings.NewReader(body)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestIsMasque(t *testing.T) {
	if !IsMasque([]byte("proxies:\n  - name: warp\n    type: masque\n")) {
		t.Error("masque yaml not detected")
	}
	if IsMasque([]byte(sampleConf)) {
		t.Error("wireguard conf detected as masque")
	}
}
