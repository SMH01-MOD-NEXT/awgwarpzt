package proton

// DeviceProfile is an Android device fingerprint sent with the login
// challenge. Proton challenges fingerprints with a captcha now and then, so
// the login rotates through several of them (src/lib/spoof.js).
type DeviceProfile struct {
	ID              string
	AndroidVersion  string
	Manufacturer    string
	Model           string
	Language        string
	RegionCode      string
	Timezone        string
	TimezoneOffset  int
	StorageCapacity float64
	Keyboards       []string
}

const (
	gboard      = "com.google.android.inputmethod.latin"
	honeyboard  = "com.samsung.android.honeyboard"
	frameType   = "me.proton.core.challenge.data.frame.ChallengeFrame.Device"
	challengeID = "vpn-android-v4-challenge-0"
)

// DeviceProfiles is the rotation pool, identical to the reference.
var DeviceProfiles = []DeviceProfile{
	{"pixel6", "12", "Google", "Pixel 6", "en", "US", "America/New_York", 240, 128, []string{gboard}},
	{"pixel8", "14", "Google", "Pixel 8", "en", "GB", "Europe/London", 0, 256, []string{gboard}},
	{"galaxys23", "13", "Samsung", "SM-S911B", "de", "DE", "Europe/Berlin", -60, 256, []string{honeyboard}},
	{"galaxya54", "14", "Samsung", "SM-A546E", "nl", "NL", "Europe/Amsterdam", -60, 128, []string{honeyboard}},
	{"xiaomi13", "13", "Xiaomi", "2211133C", "fr", "FR", "Europe/Paris", -60, 256, []string{gboard}},
	{"oneplus11", "14", "OnePlus", "CPH2449", "en", "CA", "America/Toronto", 240, 256, []string{gboard}},
}

// ProfileByID returns the device profile with the given ID, or the first one.
func ProfileByID(id string) DeviceProfile {
	for _, p := range DeviceProfiles {
		if p.ID == id {
			return p
		}
	}
	return DeviceProfiles[0]
}

// UserAgent is the Proton VPN Android user agent for a device profile.
func UserAgent(p DeviceProfile) string {
	return "PVPN/" + AppVersion + " (Android " + p.AndroidVersion + "; " + p.Manufacturer + " " + p.Model + ")"
}

// JavaStringHashCode mirrors Java's String.hashCode over code points.
func JavaStringHashCode(s string) int32 {
	var h int32
	for _, r := range s {
		h = 31*h + int32(r)
	}
	return h
}

func challengePayload(p DeviceProfile, seed string) map[string]any {
	return map[string]any{"Payload": map[string]any{challengeID: map[string]any{
		"type":                 frameType,
		"v":                    AppVersion,
		"appLang":              p.Language,
		"timezone":             p.Timezone,
		"deviceName":           JavaStringHashCode(seed + ":" + p.ID),
		"regionCode":           p.RegionCode,
		"timezoneOffset":       p.TimezoneOffset,
		"isJailbreak":          false,
		"preferredContentSize": "1.0",
		"storageCapacity":      p.StorageCapacity,
		"isDarkmodeOn":         false,
		"keyboards":            p.Keyboards,
	}}}
}
