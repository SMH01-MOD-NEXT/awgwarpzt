package bulk

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/export"
)

func TestBestEntries(t *testing.T) {
	items := []check.Item{
		{Name: "w 1", File: "193.150-8854", Text: "A"},
		{Name: "broken", File: "x"}, // no config text: skipped
		{Name: "w 2", File: "NL-FREE-1", Text: "B"},
		{Name: "w 3", File: "c", Text: "C"},
	}
	infos := []string{"ok", "ok", "partial", "ok"}
	es := BestEntries(items, infos, 2)
	if len(es) != 2 || es[0].Name != "1-193.150-8854" || es[1].Name != "2-NL-FREE-1" || es[1].Conf != "B" {
		t.Fatalf("entries %+v", es)
	}
	if !strings.Contains(es[1].Info, "partial") {
		t.Fatalf("info %q", es[1].Info)
	}

	dir := filepath.Join(t.TempDir(), "best")
	var out bytes.Buffer
	saveBest(&out, dir, 5, items, infos)
	for _, f := range []string{"1-193.150-8854.conf", "2-NL-FREE-1.conf", "3-c.conf", export.IndexFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if out.Len() == 0 {
		t.Fatal("no report")
	}

	out.Reset()
	saveBest(&out, filepath.Join(t.TempDir(), "none"), 3, nil, nil)
	if out.Len() == 0 {
		t.Fatal("no 'nothing saved' report")
	}
}

func TestItemKeepsText(t *testing.T) {
	it := item(GroupFile, "f", "f", "[Interface]\n", nil)
	if it.Text != "[Interface]\n" || it.File != "f" {
		t.Fatalf("%+v", it)
	}
}
