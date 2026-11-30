// Package i18n provides localized UI strings embedded from locales/*.json.
package i18n

import (
	"embed"
	"encoding/json"
	"os"
	"sort"
	"strings"
)

//go:embed locales/*.json
var localeFS embed.FS

var (
	catalog = map[string]map[string]string{}
	current = "en"
)

func init() {
	entries, _ := localeFS.ReadDir("locales")
	for _, e := range entries {
		data, err := localeFS.ReadFile("locales/" + e.Name())
		if err != nil {
			continue
		}
		var m map[string]string
		if json.Unmarshal(data, &m) == nil {
			catalog[strings.TrimSuffix(e.Name(), ".json")] = m
		}
	}
	SetLang(detect())
}

func detect() string {
	for _, k := range []string{"AWGWARPZT_LANG", "LC_ALL", "LANG"} {
		if v := os.Getenv(k); v != "" {
			return normalize(v)
		}
	}
	return "en"
}

func normalize(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) >= 2 {
		if _, ok := catalog[v[:2]]; ok {
			return v[:2]
		}
	}
	return "en"
}

// SetLang switches the active language; unknown codes fall back to English.
func SetLang(lang string) { current = normalize(lang) }

// Lang returns the active language code.
func Lang() string { return current }

// Available returns the sorted list of language codes.
func Available() []string {
	out := make([]string, 0, len(catalog))
	for k := range catalog {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// T returns the localized string for key, falling back to English, then the key.
func T(key string) string {
	if s, ok := catalog[current][key]; ok {
		return s
	}
	if s, ok := catalog["en"][key]; ok {
		return s
	}
	return key
}
