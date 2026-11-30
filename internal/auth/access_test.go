package auth

import "testing"

func TestParsePortal(t *testing.T) {
	origin, host, err := ParsePortal("myteam")
	if err != nil || origin != "https://myteam.cloudflareaccess.com" || host != "myteam.cloudflareaccess.com" {
		t.Fatalf("got %q %q %v", origin, host, err)
	}
	if _, _, err := ParsePortal("https://myteam.cloudflareaccess.com/warp"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParsePortal("evil.example.com"); err == nil {
		t.Fatal("expected rejection of non-Access host")
	}
}

func TestExtractToken(t *testing.T) {
	tok, err := ExtractToken("com.cloudflare.warp://myteam.cloudflareaccess.com/auth?token=aa.bb.cc")
	if err != nil || tok != "aa.bb.cc" {
		t.Fatalf("got %q %v", tok, err)
	}
	if tok, _ := ExtractToken("  xx.yy.zz "); tok != "xx.yy.zz" {
		t.Fatalf("raw token: %q", tok)
	}
}
