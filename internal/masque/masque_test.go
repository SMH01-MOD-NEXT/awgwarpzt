package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serverKey(t *testing.T) (string, string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return base64.StdEncoding.EncodeToString(der), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestRegisterAndRender(t *testing.T) {
	b64, pemKey := serverKey(t)
	const id = "0123abcd-0123-4567-89ab-0123456789ab"
	var patched bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/":
			if body["key_type"] != "curve25519" || body["tunnel_type"] != "wireguard" {
				t.Errorf("bad POST body %v", body)
			}
			_, _ = w.Write([]byte(`{"id":"` + id + `","token":"tok"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/"+id:
			if r.Header.Get("Authorization") != "Bearer tok" || body["key_type"] != "secp256r1" || body["tunnel_type"] != "masque" {
				t.Errorf("bad PATCH %v %v", r.Header, body)
			}
			der, _ := base64.StdEncoding.DecodeString(body["key"].(string))
			if _, err := x509.ParsePKIXPublicKey(der); err != nil {
				t.Errorf("client key is not SPKI: %v", err)
			}
			patched = true
			out := map[string]any{"config": map[string]any{
				"peers":     []any{map[string]any{"public_key": pemKey, "endpoint": map[string]any{"v4": "162.159.198.2:0", "host": "engage.cloudflareclient.com:2408"}}},
				"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2606:4700:110::2"}},
			}}
			_ = json.NewEncoder(w).Encode(out)
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("AWGWARPZT_MASQUE_REG_URL", srv.URL)
	d, err := Register(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !patched || d.PublicKey != b64 || d.Endpoint != "162.159.198.2" {
		t.Fatalf("device = %+v", d)
	}
	der, _ := base64.StdEncoding.DecodeString(d.PrivateKey)
	if _, err := x509.ParseECPrivateKey(der); err != nil || len(der) != 121 {
		t.Fatalf("private key is not SEC1 P-256 (%d bytes): %v", len(der), err)
	}
	conf, err := Render(d, Options{Port: 4443})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type: masque", "network: quic", "network: h2", "port: 4443", "sni: " + DefaultSNI, `ipv6: "2606:4700:110::2"`, "MATCH,WARP-select"} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	if _, err := Render(d, Options{Port: 2408}); err == nil {
		t.Error("expected port error")
	}
	if _, err := Render(d, Options{Server: "bad host\nx: 1"}); err == nil {
		t.Error("expected server error")
	}
}
