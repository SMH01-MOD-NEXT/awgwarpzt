package i18n

import "testing"

func TestLocalesHaveSameKeys(t *testing.T) {
	en := catalog["en"]
	if len(en) == 0 {
		t.Fatal("missing en locale")
	}
	for lang, m := range catalog {
		for k := range en {
			if _, ok := m[k]; !ok {
				t.Errorf("%s: missing key %q", lang, k)
			}
		}
		for k := range m {
			if _, ok := en[k]; !ok {
				t.Errorf("%s: extra key %q", lang, k)
			}
		}
	}
}

func TestFallback(t *testing.T) {
	SetLang("xx")
	if Lang() != "en" {
		t.Fatalf("lang = %s", Lang())
	}
	if T("no_such_key") != "no_such_key" {
		t.Fatal("expected key fallback")
	}
}
