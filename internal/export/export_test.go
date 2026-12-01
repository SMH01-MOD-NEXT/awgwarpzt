package export

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/config"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/endpoints"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

func TestTunnelName(t *testing.T) {
	cases := map[string]string{
		"162.159.193.150:8854": "193.150-8854",
		"8.34.146.10:8854":     "34.146.10-8854",
		"8.6.112.1:2408":       "8.6.112.1-2408",
	}
	for in, want := range cases {
		i := strings.LastIndex(in, ":")
		var port int
		for _, r := range in[i+1:] {
			port = port*10 + int(r-'0')
		}
		if got := TunnelName(in[:i], port); got != want {
			t.Errorf("TunnelName(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteZipAllCandidates(t *testing.T) {
	d := &warp.Device{
		PrivateKey: "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=",
		PublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Endpoint:   "162.159.193.4:2408",
		AddressV4:  "172.16.0.2",
	}
	cands := endpoints.ZTCandidates(false)
	var buf bytes.Buffer
	n, err := WriteZip(&buf, d, config.Options{Format: config.FormatWireGuard}, cands, time.Unix(0, 0))
	if err != nil || n != len(cands) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != len(cands)+1 {
		t.Fatalf("entries = %d, want %d", len(zr.File), len(cands)+1)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		if f.Name == IndexFile {
			continue
		}
		base := f.Name[strings.LastIndex(f.Name, "/")+1:]
		base = strings.TrimSuffix(base, ".conf")
		if len(base) > 15 || names[base] {
			t.Errorf("bad or duplicate tunnel name %q", base)
		}
		names[base] = true
	}
	f, _ := zr.Open(zr.File[0].Name)
	b, _ := io.ReadAll(f)
	if !strings.Contains(string(b), "Endpoint = "+cands[0].Host) {
		t.Fatalf("first config does not use its endpoint:\n%s", b)
	}
}
