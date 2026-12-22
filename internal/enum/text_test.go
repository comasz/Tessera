package enum

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBannerTextKeepsPrintableASCIIAndCollapsesTheRest(t *testing.T) {
	for name, tc := range map[string]struct {
		in   string
		want string
	}{
		"a plain line":              {"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"},
		"nothing":                   {"", ""},
		"only line breaks":          {"\r\n\r\n", ""},
		"only blanks":               {" \t \n ", ""},
		"several lines in one":      {"220 mail.example.com ESMTP\r\n220-more\r\n", "220 mail.example.com ESMTP 220-more"},
		"runs of blanks are one":    {"a   b\t\tc", "a b c"},
		"leading and trailing":      {"  a  ", "a"},
		"a NUL is a dot":            {"\x00", "."},
		"a run of NULs is one dot":  {"\x00\x00\x00", "."},
		"binary around a version":   {"J\x00\x00\x00\n5.7.30-log\x00", "J.5.7.30-log."},
		"a dot beats a blank":       {"a \x00 b", "a.b"},
		"escape sequences":          {"\x1b[2J\x1b[31mhello", ".[2J.[31mhello"},
		"a multi-byte letter":       {"Gr\xc3\xbc\xc3\x9fe", "Gr.e"},
		"a right-to-left override":  {"a\xe2\x80\xaeb", "a.b"},
		"a delete":                  {"a\x7fb", "a.b"},
		"a byte over 127":           {"a\xffb", "a.b"},
		"a trailing control":        {"abc\x07", "abc."},
		"a leading control":         {"\x07abc", ".abc"},
		"the whole printable range": {"!\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~", "!\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~"},
	} {
		t.Run(name, func(t *testing.T) {
			got, cut := bannerText([]byte(tc.in), 200)
			if got != tc.want || cut {
				t.Errorf("bannerText(%q) = %q, %v; want %q", tc.in, got, cut, tc.want)
			}
		})
	}
}

func TestBannerTextIsCutAtTheLimitAndSaysSo(t *testing.T) {
	got, cut := bannerText([]byte(strings.Repeat("a", 5000)), 200)
	if len(got) != 200 || !cut {
		t.Errorf("len %d cut %v", len(got), cut)
	}
	if got, cut := bannerText([]byte(strings.Repeat("a", 200)), 200); len(got) != 200 || cut {
		t.Errorf("text exactly at the limit: len %d cut %v", len(got), cut)
	}
	if got, cut := bannerText([]byte(strings.Repeat("a", 201)), 200); len(got) != 200 || !cut {
		t.Errorf("one over the limit: len %d cut %v", len(got), cut)
	}
	// A cut that lands on a blank does not leave the blank behind.
	if got, cut := bannerText([]byte("aaaa bbbb"), 5); got != "aaaa" || !cut {
		t.Errorf("got %q, %v", got, cut)
	}
	// The limit counts what is kept, dots included.
	if got, cut := bannerText([]byte("a\x00b\x00c\x00d"), 4); got != "a.b." || !cut {
		t.Errorf("got %q, %v", got, cut)
	}
}

func TestNoByteValueGetsPastBannerText(t *testing.T) {
	all := make([]byte, 0, 256*2)
	for b := range 256 {
		all = append(all, byte(b), 'x')
	}
	for _, in := range [][]byte{all, append([]byte("x"), all...), nil, {0}, {0xff, 0xfe}} {
		for _, limit := range []int{1, 16, 200, 1024} {
			got, _ := bannerText(in, limit)
			if len(got) > limit || !utf8.ValidString(got) {
				t.Fatalf("limit %d: %q", limit, got)
			}
			for i := range len(got) {
				if c := got[i]; c != ' ' && (c < 0x21 || c > 0x7e) {
					t.Fatalf("limit %d: byte %#x in %q", limit, c, got)
				}
			}
			if strings.HasPrefix(got, " ") || strings.HasSuffix(got, " ") || strings.Contains(got, "  ") {
				t.Fatalf("limit %d: stray blanks in %q", limit, got)
			}
		}
	}
}
