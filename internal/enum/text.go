package enum

import (
	"strings"
	"unicode"
	"unicode/utf8"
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

// bannerText turns what a server sent first into text that is safe to show and
// to keep: printable ASCII only, one line, at most limit characters. The server's
// bytes are untrusted and can be anything, so nothing but the characters from "!"
// to "~" and the spaces between them survives; a run of line breaks and blanks
// becomes one space, and a run of any other byte (a control character, a NUL, a
// byte of a multi-byte character, an escape sequence's lead) becomes one ".", so
// that a binary greeting still shows the version text inside it. The second
// result says the text is not all of what was sent: the text was cut at limit.
func bannerText(data []byte, limit int) (text string, cut bool) {
	var (
		b       strings.Builder
		pending byte // 0, ' ' or '.': what the last run of non-text bytes becomes
	)
	for _, c := range data {
		switch {
		case c > ' ' && c < 0x7f:
			switch {
			case pending == '.':
				b.WriteByte('.')
			case pending == ' ' && b.Len() > 0:
				b.WriteByte(' ')
			}
			pending = 0
			b.WriteByte(c)
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if pending == 0 {
				pending = ' '
			}
		default:
			pending = '.'
		}
	}
	if pending == '.' {
		b.WriteByte('.')
	}
	text = b.String()
	if len(text) > limit {
		return strings.TrimRight(text[:limit], " "), true
	}
	return text, false
}

// isPlain says whether s is text that plain or plainN could have produced with
// the given limit: valid text, one line, only printable characters with single
// spaces between words and none at the ends, and at most limit characters. A
// text that was cut ends in an ellipsis, so with cut set one more character is
// allowed when it is that. It is how a stored record's text is checked, since
// nothing in a record read back is trusted to have been cleaned.
func isPlain(s string, limit int, cut bool) bool {
	if !utf8.ValidString(s) || s != strings.Join(strings.Fields(s), " ") {
		return false
	}
	for _, r := range s {
		if r != ' ' && !unicode.IsPrint(r) {
			return false
		}
	}
	n := utf8.RuneCountInString(s)
	return n <= limit || (cut && n == limit+1 && strings.HasSuffix(s, "…"))
}

// isBannerText says whether s is text that bannerText could have produced with
// the given limit: printable ASCII from "!" to "~", with single spaces between
// runs of it and none at the ends, at most limit bytes.
func isBannerText(s string, limit int) bool {
	if len(s) > limit {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c > ' ' && c < 0x7f:
		case c == ' ' && i > 0 && i < len(s)-1 && s[i-1] != ' ':
		default:
			return false
		}
	}
	return true
}
