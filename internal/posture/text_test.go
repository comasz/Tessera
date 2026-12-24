package posture

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestKeptTextIsPrintableASCIIOnOneLineWithinItsLimit(t *testing.T) {
	cases := []struct {
		name  string
		s     string
		limit int
		empty bool
		want  string
	}{
		{"plain", "A plain title: with ~ symbols!", 40, false, ""},
		{"every printable ASCII inside", "a" + string(rune(0x20)) + "!\"#$%&'()*+,-./0123456789:;<=>?@AZ[\\]^_`az{|}~" + "z", 100, false, ""},
		{"empty where it must not be", "", 10, false, "is empty"},
		{"empty where it may be", "", 10, true, ""},
		{"at the limit", "abcde", 5, false, ""},
		{"one past the limit", "abcdef", 5, false, "longer than the limit"},
		{"a leading space", " a", 10, false, "starts or ends with a space"},
		{"a trailing space", "a ", 10, false, "starts or ends with a space"},
		{"a trailing tab", "a\t", 10, false, "starts or ends with a space"},
		{"a trailing line break", "a\n", 10, false, "starts or ends with a space"},
		{"spaces only", "    ", 10, true, "starts or ends with a space"},
		{"a line break inside", "a\nb", 10, false, "not printable ASCII"},
		{"a carriage return inside", "a\rb", 10, false, "not printable ASCII"},
		{"a tab inside", "a\tb", 10, false, "not printable ASCII"},
		{"a NUL", "a\x00b", 10, false, "not printable ASCII"},
		{"DEL", "a\x7fb", 10, false, "not printable ASCII"},
		{"an escape", "a\x1bb", 10, false, "not printable ASCII"},
		{"a byte past ASCII", "a\x80b", 10, false, "not printable ASCII"},
		{"a letter past ASCII", "a" + string(rune(0xe9)) + "b", 10, false, "not printable ASCII"},
		{"a bidi override", "a" + string(rune(0x202e)) + "b", 10, false, "not printable ASCII"},
		{"a zero-width space", "a" + string(rune(0x200b)) + "b", 10, false, "not printable ASCII"},
		{"a line separator", "a" + string(rune(0x2028)) + "b", 10, false, "not printable ASCII"},
		{"invalid UTF-8", "a\xffb", 10, false, "not printable ASCII"},
	}
	for _, c := range cases {
		got := textProblem(c.s, c.limit, c.empty)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCleaningTurnsAnythingIntoKeptText(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		limit int
		want  string
	}{
		{"plain text is left alone", "the engine said no", 100, "the engine said no"},
		{"a line break becomes a dot", "one\ntwo", 100, "one.two"},
		{"a run of bad bytes is one dot", "one\n\r\t\x00\x1btwo", 100, "one.two"},
		{"two runs are two dots", "a\nb\nc", 100, "a.b.c"},
		{"a letter past ASCII is a dot per byte run", "caf" + string(rune(0xe9)) + "!", 100, "caf.!"},
		{"a bidi override is a dot", "a" + string(rune(0x202e)) + "b", 100, "a.b"},
		{"the ends are trimmed", "  hello  ", 100, "hello"},
		{"a bad byte at the end stays a dot", "hello\n", 100, "hello."},
		{"only bad bytes", "\n\n\n", 100, "."},
		{"empty", "", 100, ""},
		{"at the limit", "abcdef", 6, "abcdef"},
		{"one past the limit is cut and marked", "abcdefg", 6, "abc..."},
		{"a cut never leaves a space before the mark", "abc    defghi", 8, "abc..."},
		{"a long one", strings.Repeat("x", 5000), 300, strings.Repeat("x", 297) + "..."},
	}
	for _, c := range cases {
		got := clean(c.in, c.limit)
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if textProblem(got, c.limit, true) != "" || !utf8.ValidString(got) {
			t.Errorf("%s: %q is not fit to keep", c.name, got)
		}
	}
}
