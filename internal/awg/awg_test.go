package awg

import (
	"encoding/hex"
	"strings"
	"testing"
)

// seqReader yields deterministic bytes 0x00, 0x01, 0x02, ... for reproducible tests.
type seqReader struct{ n byte }

func (r *seqReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.n
		r.n++
	}
	return len(p), nil
}

// golden is the QUIC Initial for www.cloudflare.com with sequential randomness
// (dcid=0x00, random=0x01..0x20). It was produced by the reference quic.js and a
// faithful Node reimplementation, which agree byte-for-byte with this port.
const golden = "c40000000101000000405c0e886f2aede60545cfdf6aea3830c6b5d0c889d6ad0f2e451368bdee603817e26d42cfc7e61481510c6c1da92a87602960cb93cfe2a7054deb26cad611f5f083aa6550982eca5e9ce3f3c005421f24c4302129f80715fa56589839db"

func TestQUICInitialGolden(t *testing.T) {
	pkt, err := quicInitial("www.cloudflare.com", &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(pkt); got != golden {
		t.Fatalf("packet mismatch:\n got %s\nwant %s", got, golden)
	}
}

func TestVarint(t *testing.T) {
	cases := map[int]string{0: "00", 0x3f: "3f", 0x40: "4040", 0x3fff: "7fff", 0x4000: "80004000"}
	for in, want := range cases {
		if got := hex.EncodeToString(varint(in)); got != want {
			t.Errorf("varint(%d) = %s, want %s", in, got, want)
		}
	}
}

func TestGenerateI1Format(t *testing.T) {
	line, err := GenerateI1("www.cloudflare.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "I1 = <b 0x") || !strings.HasSuffix(line, ">") {
		t.Fatalf("unexpected format: %s", line)
	}
}
