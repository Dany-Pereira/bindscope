// Package report renders a scan report as a terminal table or as JSON.
package report

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Terminal makes an attacker-influenced string (process name, container
// name) safe for a terminal: control characters, escape sequences, format
// characters such as bidirectional overrides, and invalid UTF-8 are shown
// as visible escapes. The result is clipped to max runes.
func Terminal(s string, max int) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		var piece string
		switch {
		case r == utf8.RuneError && size == 1:
			piece = fmt.Sprintf(`\x%02x`, s[i])
		case r == '\\':
			piece = `\\`
		case needsEscape(r):
			if r < 0x100 {
				piece = fmt.Sprintf(`\x%02x`, r)
			} else {
				piece = fmt.Sprintf(`\u%04x`, r)
			}
		default:
			piece = string(r)
		}
		i += size
		pr := utf8.RuneCountInString(piece)
		if max > 0 && n+pr > max {
			b.WriteString("...")
			return b.String()
		}
		b.WriteString(piece)
		n += pr
	}
	return b.String()
}

// needsEscape covers C0 and C1 controls, DEL, format characters (including
// bidirectional overrides and zero-width characters), and anything else
// that is not printable.
func needsEscape(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
		unicode.Is(unicode.Cf, r) || !unicode.IsPrint(r)
}

// escapeJSON rewrites characters that encoding/json leaves raw but that a
// terminal would interpret (DEL, C1 controls, format characters) as \u
// escapes. encoding/json only emits non-ASCII and DEL inside strings, so
// this rewrite cannot change the document structure.
func escapeJSON(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r > 0x7f && unicode.Is(unicode.Cf, r)) {
			if out == nil {
				out = make([]byte, 0, len(b)+16)
				out = append(out, b[:i]...)
			}
			if r > 0xffff {
				r1, r2 := utf16Surrogates(r)
				out = fmt.Appendf(out, `\u%04x\u%04x`, r1, r2)
			} else {
				out = fmt.Appendf(out, `\u%04x`, r)
			}
		} else if out != nil {
			out = append(out, b[i:i+size]...)
		}
		i += size
	}
	if out == nil {
		return b
	}
	return out
}

func utf16Surrogates(r rune) (rune, rune) {
	r -= 0x10000
	return 0xd800 + (r>>10)&0x3ff, 0xdc00 + r&0x3ff
}
