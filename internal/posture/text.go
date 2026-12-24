package posture

import "strings"

// Bounds on the text this package keeps. Tessera writes the title, detail and
// labels itself, so their sizes are fixed here and not in the settings; the
// settings bound what is copied from a run into a fact (posture.max_fact_chars).
const (
	maxCheckName = 40
	maxTitle     = 120
	maxDetail    = 600
	maxLabel     = 40
	maxWhy       = 300
)

// textProblem says in words what is wrong with s as a piece of kept text, or
// returns "" when nothing is. Kept text is printable ASCII on one line with no
// space at either end, at most limit characters, and not empty unless it may be.
// The words never quote s: the text may be the very thing that is wrong.
func textProblem(s string, limit int, mayBeEmpty bool) string {
	switch {
	case s == "" && mayBeEmpty:
		return ""
	case s == "":
		return "is empty"
	case len(s) > limit:
		return "is longer than the limit"
	case s != strings.TrimSpace(s):
		return "starts or ends with a space"
	}
	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' {
			return "holds a character that is not printable ASCII (a line break, a control character or a letter outside ASCII)"
		}
	}
	return ""
}

// clean makes text that came from somewhere this package does not control (an
// error a check returned, the reason an engine gave) fit to keep: every run of
// characters outside printable ASCII becomes one dot, the ends are trimmed, and
// the length is cut to limit with "..." marking the cut.
func clean(s string, limit int) string {
	var b strings.Builder
	dot := false
	for i := range len(s) {
		c := s[i]
		if c >= ' ' && c <= '~' {
			b.WriteByte(c)
			dot = false
		} else if !dot {
			b.WriteByte('.')
			dot = true
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > limit {
		out = strings.TrimSpace(out[:limit-3]) + "..."
	}
	return out
}
