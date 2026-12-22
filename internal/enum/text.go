package enum

import (
	"strings"
	"unicode"
)

// maxWhy bounds the explanation kept with a state.
const maxWhy = 300

// plain makes text safe to show an operator and to keep in a record: valid
// text, one line, no control or invisible characters, bounded in length.
func plain(s string) string { return plainN(s, maxWhy) }

// plainN is plain with the length set by the caller: at most limit characters,
// and a cut is marked with an ellipsis.
func plainN(s string, limit int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit]) + "…"
	}
	return s
}
