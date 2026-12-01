package warp

import "testing"

func TestToDevice(t *testing.T) {
	var r regResponse
	r.ID = "dev"
	r.Config.ClientID = "AQID"
	r.Config.Interface.Addresses.V4 = "172.16.0.2"
	r.Config.Interface.Addresses.V6 = "2606:4700::2"
	r.Config.Peers = append(r.Config.Peers, r.Config.Peers...)
	r.Config.Peers = r.Config.Peers[:0]
	key := "bmOMjxnN0bq6Z5sVxw5qEGvs+0XHDrZ6U+1nqT1zmGU="
	_ = key
	priv, pub, err := generateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	r.Config.Peers = append(r.Config.Peers, struct {
		PublicKey string       `json:"public_key"`
		Endpoint  peerEndpoint `json:"endpoint"`
	}{PublicKey: pub, Endpoint: peerEndpoint{Host: "engage.cloudflareclient.com:2408", V4: "162.159.193.4:0", Ports: []int{2408, 500}}})
	d, err := toDevice(priv, &r)
	if err != nil {
		t.Fatal(err)
	}
	if d.Endpoint != "162.159.193.4:2408" {
		t.Fatalf("endpoint = %s, want the v4 tunnel address", d.Endpoint)
	}
	if d.Reserved[0] != 1 || d.Reserved[1] != 2 || d.Reserved[2] != 3 {
		t.Fatalf("reserved = %v", d.Reserved)
	}
	r.Config.ClientID = "AQ=="
	if _, err := toDevice(priv, &r); err == nil {
		t.Fatal("expected reserved error")
	}
}
