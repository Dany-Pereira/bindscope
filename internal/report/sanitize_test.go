package report

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTerminal(t *testing.T) {
	tests := map[string]string{
		"postgres":           "postgres",
		"\x1b[31mred\x1b[0m": `\x1b[31mred\x1b[0m`,
		"bell\x07":           `bell\x07`,
		"del\x7f":            `del\x7f`,
		"nl\nx":              `nl\x0ax`,
		"c1\u0085":           `c1\x85`,
		"rlo\u202eexe":       `rlo\u202eexe`,
		"zero\u200bwidth":    `zero\u200bwidth`,
		"bad\xffutf8":        `bad\xffutf8`,
		`back\slash`:         `back\\slash`,
		"a\u00e7\u00e3o":     "a\u00e7\u00e3o",
		"\x1b]0;title\x07":   `\x1b]0;title\x07`,
	}
	for in, want := range tests {
		if got := Terminal(in, 0); got != want {
			t.Errorf("Terminal(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Terminal("abcdefghij", 5); got != "abcde..." {
		t.Errorf("clip = %q", got)
	}
	if got := Terminal("\x1b\x1b\x1b", 6); strings.Contains(got, "\x1b") {
		t.Errorf("clipping left a raw escape: %q", got)
	}
}

func TestEscapeJSON(t *testing.T) {
	raw, err := json.Marshal(map[string]string{"n": "a\x7fb\u0085c\u202ed\U000E0041e"})
	if err != nil {
		t.Fatal(err)
	}
	got := string(escapeJSON(raw))
	for _, bad := range []string{"\x7f", "\u0085", "\u202e", "\U000E0041"} {
		if strings.Contains(got, bad) {
			t.Errorf("raw %q left in %s", bad, got)
		}
	}
	var back map[string]string
	if err := json.Unmarshal([]byte(got), &back); err != nil {
		t.Fatalf("escaped JSON no longer parses: %v", err)
	}
	if back["n"] != "a\x7fb\u0085c\u202ed\U000E0041e" {
		t.Errorf("round trip changed the value: %q", back["n"])
	}
}

func FuzzTerminal(f *testing.F) {
	f.Add("\x1b[2J\u202e\x00ok")
	f.Fuzz(func(t *testing.T, s string) {
		out := Terminal(s, 40)
		for _, r := range out {
			if needsEscape(r) {
				t.Fatalf("Terminal(%q) left %U", s, r)
			}
		}
	})
}
