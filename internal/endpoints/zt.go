package endpoints

import (
	"strconv"
	"strings"
)

// Candidate is an endpoint checked by the Zero Trust handshake scan.
type Candidate struct {
	Host     string
	Port     int
	Passed   bool // answered the handshake from the scan host
	Verified bool // carried traffic in a full-tunnel test (see ZTVerified)
}

// ZTCandidates returns the scanned endpoints in IP/port order. With
// onlyPassed it returns just the pairs that answered the handshake. A pair
// that did not answer may still work from another network, and vice versa.
func ZTCandidates(onlyPassed bool) []Candidate {
	verified := make(map[string]bool, len(ztVerified))
	for _, s := range ztVerified {
		verified[s] = true
	}
	ok := make(map[string]bool, len(ztPassed))
	for _, s := range ztPassed {
		ok[s] = true
	}
	out := make([]Candidate, 0, len(ztChecked))
	for _, s := range ztChecked {
		if onlyPassed && !ok[s] {
			continue
		}
		c := splitCandidate(s)
		c.Passed, c.Verified = ok[s], verified[s]
		out = append(out, c)
	}
	return out
}

// ZTVerified returns the endpoints that carried real traffic through the Zero
// Trust tunnel, best latency first. This is the default endpoint set; the
// first entry is the default endpoint for generated configs.
func ZTVerified() []Candidate {
	out := make([]Candidate, 0, len(ztVerified))
	for _, s := range ztVerified {
		c := splitCandidate(s)
		c.Passed, c.Verified = true, true
		out = append(out, c)
	}
	return out
}

func splitCandidate(s string) Candidate {
	i := strings.LastIndex(s, ":")
	port, _ := strconv.Atoi(s[i+1:])
	return Candidate{Host: s[:i], Port: port}
}
