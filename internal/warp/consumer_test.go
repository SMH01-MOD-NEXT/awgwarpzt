package warp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterConsumer(t *testing.T) {
	_, peer, err := generateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Cf-Access-Jwt-Assertion") != "" {
			t.Errorf("unexpected request %s, jwt=%q", r.Method, r.Header.Get("Cf-Access-Jwt-Assertion"))
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["type"] != "Android" || body["warp_enabled"] != true {
			t.Errorf("bad body %v (%v)", body, err)
		}
		var resp regResponse
		resp.ID, resp.Token = "id", "tok"
		resp.Config.ClientID = "AQID"
		resp.Config.Interface.Addresses.V4 = "172.16.0.2"
		resp.Config.Interface.Addresses.V6 = "2606:4700:110::2"
		resp.Config.Peers = append(resp.Config.Peers, struct {
			PublicKey string       `json:"public_key"`
			Endpoint  peerEndpoint `json:"endpoint"`
		}{PublicKey: peer, Endpoint: peerEndpoint{Host: "engage.cloudflareclient.com:2408", V4: "162.159.192.1:0"}})
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	t.Setenv("AWGWARPZT_CONSUMER_REG_URL", srv.URL)
	d, err := RegisterConsumer(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !d.Consumer || d.Endpoint != "162.159.192.1:2408" || d.PublicKey != peer {
		t.Fatalf("device = %+v", d)
	}
}
