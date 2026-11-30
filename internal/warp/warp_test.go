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
	type peer = struct {
		PublicKey string `json:"public_key"`
		Endpoint  struct {
			Host string `json:"host"`
		} `json:"endpoint"`
	}
	var p peer
	p.PublicKey = pub
	p.Endpoint.Host = "162.159.193.10:2408"
	r.Config.Peers = append(r.Config.Peers, p)
	d, err := toDevice(priv, &r)
	if err != nil {
		t.Fatal(err)
	}
	if d.Reserved[0] != 1 || d.Reserved[1] != 2 || d.Reserved[2] != 3 {
		t.Fatalf("reserved = %v", d.Reserved)
	}
	r.Config.ClientID = "AQ=="
	if _, err := toDevice(priv, &r); err == nil {
		t.Fatal("expected reserved error")
	}
}
