package awg

import (
	_ "embed"
	"strings"
)

//go:embed presets/quic_i1.txt
var quicPresetHex string

//go:embed presets/sip_i1.txt
var sipI1Hex string

//go:embed presets/sip_i2.txt
var sipI2Hex string

// QUICPreset returns the bundled QUIC Initial masking directive (variant 1).
func QUICPreset() string {
	return "I1 = <b 0x" + strings.TrimSpace(quicPresetHex) + ">"
}

// SIPPreset returns the bundled SIP INVITE masking directives (variant 3).
func SIPPreset() string {
	return "I1 = <b 0x" + strings.TrimSpace(sipI1Hex) + ">\nI2 = <b 0x" + strings.TrimSpace(sipI2Hex) + ">"
}
