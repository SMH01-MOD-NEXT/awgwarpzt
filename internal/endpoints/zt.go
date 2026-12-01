package endpoints

import (
	"strconv"
	"strings"
)

// Candidate is an endpoint checked by the Zero Trust handshake scan.
type Candidate struct {
	Host   string
	Port   int
	Passed bool // answered the handshake from the scan host
}

// ZTCandidates returns the scanned endpoints in IP/port order. With
// onlyPassed it returns just the pairs that answered the handshake. A pair
// that did not answer may still work from another network, and vice versa.
func ZTCandidates(onlyPassed bool) []Candidate {
	ok := make(map[string]bool, len(ztPassed))
	for _, s := range ztPassed {
		ok[s] = true
	}
	out := make([]Candidate, 0, len(ztChecked))
	for _, s := range ztChecked {
		if onlyPassed && !ok[s] {
			continue
		}
		i := strings.LastIndex(s, ":")
		port, _ := strconv.Atoi(s[i+1:])
		out = append(out, Candidate{Host: s[:i], Port: port, Passed: ok[s]})
	}
	return out
}
