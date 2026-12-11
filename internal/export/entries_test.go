package export

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/proton"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

const (
	testPriv = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04="
	testPub  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

func testDevice() *warp.Device {
	return &warp.Device{PrivateKey: testPriv, PublicKey: testPub, Endpoint: "162.159.193.4:2408", AddressV4: "172.16.0.2"}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{
		"NL-FREE#12":            "NL-FREE-12",
		"  a//b  ":              "a-b",
		"":                      "config",
		"###":                   "config",
		"Нидерланды":            "config",
		"very-long-server-name": "very-long-serve",
	}
	for in, want := range cases {
		if got := SafeName(in); got != want {
			t.Errorf("SafeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRanked(t *testing.T) {
	cases := []struct {
		rank, total int
		name, want  string
	}{
		{1, 10, "34.146.10-8854", "01-146.10-8854"},
		{3, 5, "NL-FREE-12", "3-NL-FREE-12"},
		{12, 100, "registered", "012-registered"},
	}
	for _, c := range cases {
		got := Ranked(c.rank, c.total, c.name)
		if got != c.want || len(got) > maxNameLen {
			t.Errorf("Ranked(%d, %d, %q) = %q, want %q", c.rank, c.total, c.name, got, c.want)
		}
	}
}

func TestWarpEntries(t *testing.T) {
	d := testDevice()
	es, err := WarpEntries(d, config.Options{Format: config.FormatWireGuard}, []string{"162.159.192.1", "162.159.192.2"}, []int{2408, 500})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 5 {
		t.Fatalf("entries = %d, want 5", len(es))
	}
	if es[0].Name != RegisteredTun || !strings.Contains(es[0].Conf, "Endpoint = "+d.Endpoint) {
		t.Fatalf("registered entry %+v", es[0])
	}
	if es[1].Dir != DirEndpoints || !strings.Contains(es[1].Conf, "Endpoint = 162.159.192.1:2408") {
		t.Fatalf("catalogue entry %+v", es[1])
	}
	var buf bytes.Buffer
	if n, err := Write(&buf, es, time.Unix(0, 0)); err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 6 || zr.File[0].Name != "registered.conf" || zr.File[1].Name != "endpoints/159.192.1-2408.conf" {
		var names []string
		for _, f := range zr.File {
			names = append(names, f.Name)
		}
		t.Fatalf("files %v", names)
	}
}

func TestProtonEntries(t *testing.T) {
	a := &proton.Account{UID: "u", PrivateKey: testPriv}
	srv := func(name, cc, key string) proton.Server {
		return proton.Server{ID: name, Name: name, ExitCountry: cc, City: "C", EntryIP: "185.107.56.10", PublicKey: key}
	}
	servers := []proton.Server{srv("NL-FREE#1", "NL", testPub), srv("DE-FREE#2", "DE", testPub), srv("JP-FREE#3", "JP", "broken")}
	es, skipped, err := ProtonEntries(a, servers, proton.Options{Preset: proton.DefaultPreset})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || skipped != 1 {
		t.Fatalf("entries %d skipped %d", len(es), skipped)
	}
	if es[0].Dir != "NL" || es[0].Name != "NL-FREE-1" || es[0].Endpoint != "185.107.56.10:51820" {
		t.Fatalf("entry %+v", es[0])
	}
	if !strings.Contains(es[0].Conf, "185.107.56.10:51820") {
		t.Fatalf("config:\n%s", es[0].Conf)
	}
	if _, _, err := ProtonEntries(a, servers[2:], proton.Options{}); err == nil {
		t.Fatal("want an error when nothing renders")
	}
}

func TestWriteDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "best")
	es := []Entry{{Name: "a", Conf: "A"}, {Name: "A", Conf: "B"}, {Dir: "NL", Name: "x", Conf: "X"}}
	files, err := WriteDir(dir, es)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(files, ",") != "a.conf,A_2.conf,NL/x.conf" {
		t.Fatalf("files %v", files)
	}
	st, err := os.Stat(filepath.Join(dir, "A_2.conf"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v %v", st, err)
	}
	idx, err := os.ReadFile(filepath.Join(dir, IndexFile))
	if err != nil || !strings.HasPrefix(string(idx), "file,endpoint,info\n") {
		t.Fatalf("index %q %v", idx, err)
	}
}
