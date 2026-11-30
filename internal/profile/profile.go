// Package profile persists registered WARP devices on disk.
//
// Security: the store lives in a 0700 directory and is written atomically with
// 0600 permissions because it contains WireGuard private keys. Access JWTs are
// never stored.
package profile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/warp"
)

// Profile is a saved WARP Zero Trust device.
type Profile struct {
	Name    string       `json:"name"`
	Team    string       `json:"team,omitempty"`
	Email   string       `json:"email,omitempty"`
	Device  *warp.Device `json:"device"`
	Created time.Time    `json:"created"`
}

type store struct {
	Profiles []*Profile `json:"profiles"`
}

// Dir returns the profile directory (AWGWARPZT_HOME or the user config dir).
func Dir() (string, error) {
	if v := os.Getenv("AWGWARPZT_HOME"); v != "" {
		return v, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "awgwarpzt"), nil
}

// Load reads all saved profiles. A missing store yields no profiles.
func Load() ([]*Profile, error) {
	d, err := Dir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(d, "profiles.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s store
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return s.Profiles, nil
}

// Save persists all profiles atomically.
func Save(profiles []*Profile) error {
	d, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(store{Profiles: profiles}, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(d, "profiles.json")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Upsert adds or replaces a profile by name.
func Upsert(profiles []*Profile, pr *Profile) []*Profile {
	for i, existing := range profiles {
		if existing.Name == pr.Name {
			profiles[i] = pr
			return profiles
		}
	}
	return append(profiles, pr)
}

// Delete removes a profile by name.
func Delete(profiles []*Profile, name string) []*Profile {
	out := make([]*Profile, 0, len(profiles))
	for _, pr := range profiles {
		if pr.Name != name {
			out = append(out, pr)
		}
	}
	return out
}
