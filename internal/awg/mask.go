package awg

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// MaskPackets returns the raw I-packets an AmneziaWG client sends before each
// handshake for the given masking variant (0 = none, 1 = QUIC preset,
// 2 = fresh QUIC Initial, 3 = SIP preset).
func MaskPackets(variant int) ([][]byte, error) {
	var directives string
	switch variant {
	case 0:
		return nil, nil
	case 1:
		directives = QUICPreset()
	case 2:
		d, err := GenerateI1("www.cloudflare.com")
		if err != nil {
			return nil, err
		}
		directives = d
	case 3:
		directives = SIPPreset()
	default:
		return nil, fmt.Errorf("unknown variant %d", variant)
	}
	var out [][]byte
	for _, line := range strings.Split(directives, "\n") {
		i, j := strings.Index(line, "<b 0x"), strings.LastIndex(line, ">")
		if i < 0 || j < i {
			continue
		}
		b, err := hex.DecodeString(line[i+len("<b 0x") : j])
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// JunkParams returns Jc, Jmin and Jmax from WarpAWG2.
func JunkParams() (count, minLen, maxLen int) {
	for _, p := range WarpAWG2 {
		v, _ := strconv.Atoi(p.Value)
		switch p.Key {
		case "Jc":
			count = v
		case "Jmin":
			minLen = v
		case "Jmax":
			maxLen = v
		}
	}
	return
}
