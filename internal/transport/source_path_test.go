package transport

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// A source shape may put the subject in the path (a registration record is asked
// for as /…/domain/<name>). That is the one place a subject lands that is not a
// query value, so these tests hold it to the same rule: whatever the subject is,
// the URL keeps its scheme, its host and the start of its path, and the subject
// comes back out as one plain value.

// hostileSubjects are written to read as something other than a name: another
// path, another host, another parameter, a header, a step up the path.
var hostileSubjects = []string{
	"example.com", "example.com&output=xml", "example.com&name=x", "example.com#frag", "example.com/../x",
	"a@b.example.com", "example.com\r\nX: y", "example.com%0d%0a", "[::1]", "example.com?x=1", " example.com",
	"example.com;x=1", "//other.example.net", "example.com\\@other.example.net", "ex ample.com", "é.example.com",
	"", "*.example.com", "example.com/pdns/query", "%2e%2e/x", "example.com\x00", ".", "..", "../..", "./", "/",
	"example.com/", "/example.com", "example.com/x/y", "%2F", "%252F", "..;/x", "example.com,example.net", "\xff\xfe",
	"example.com:443", "https://other.example.net/", "example.com%00", "example.com%2f..%2fx", "a b\tc", "∕", "．．",
}

// builtProblem says what is wrong with the URL a shape builds for a subject, or
// returns "" when it is as narrow as it must be: https, the source's host, the
// shape's own path with the subject, if it is in the path, as one plain segment
// after it, and every query parameter reading back whole.
func builtProblem(shape sourceShape, subject string) string {
	target := shape.build(srcHost, subject)
	u, err := url.Parse(target)
	if err != nil {
		return "it does not parse: " + err.Error()
	}
	if u.Scheme != "https" || u.Host != srcHost || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.ForceQuery {
		return "the scheme, host or ending changed: " + target
	}

	if shape.subjectInPath {
		rest, ok := strings.CutPrefix(u.EscapedPath(), shape.path)
		if !ok {
			return "the path does not start as the shape says: " + target
		}
		if strings.ContainsAny(rest, "/?#") || rest == "." || rest == ".." {
			return "the subject is more than one segment of the path: " + target
		}
		if back, err := url.PathUnescape(rest); err != nil || back != subject {
			return "the subject does not read back from the path: " + target
		}
		if u.Path != shape.path+subject {
			return "the decoded path is not the shape's path and the subject: " + target
		}
	} else if u.Path != shape.path || u.RawPath != "" {
		return "the path is not the shape's: " + target
	}

	own := shape.values(subject)
	if len(own) == 0 {
		if u.RawQuery != "" {
			return "a query was added to a request that has none: " + target
		}
		return ""
	}
	if len(u.Query()) != len(own) {
		return "the query has the wrong parameters: " + target
	}
	for k, v := range own {
		if got := u.Query()[k]; len(got) != 1 || got[0] != v[0] {
			return "parameter " + k + " does not read back whole: " + target
		}
	}
	return ""
}

// recordLookup is a shape of the kind that puts the subject in the path and has
// no query. It is the test's own; the real ones are in sourceShapes.
var recordLookup = sourceShape{path: "/lookup/domain/", subjectInPath: true, accept: "application/json"}

func TestASubjectInThePathIsOneSegmentWhateverItSays(t *testing.T) {
	for _, subject := range hostileSubjects {
		if why := builtProblem(recordLookup, subject); why != "" {
			t.Errorf("%q: %s", subject, why)
		}
	}
}

func TestASubjectInThePathIsWrittenOutAsExpected(t *testing.T) {
	cases := map[string]string{
		"example.com":      "https://ct.example.com/lookup/domain/example.com",
		"xn--bcher-kva.de": "https://ct.example.com/lookup/domain/xn--bcher-kva.de",
		"a/b":              "https://ct.example.com/lookup/domain/a%2Fb",
		"a?b=1":            "https://ct.example.com/lookup/domain/a%3Fb=1",
		"a#b":              "https://ct.example.com/lookup/domain/a%23b",
		"a b":              "https://ct.example.com/lookup/domain/a%20b",
		"a%2Fb":            "https://ct.example.com/lookup/domain/a%252Fb",
		".":                "https://ct.example.com/lookup/domain/%2E",
		"..":               "https://ct.example.com/lookup/domain/%2E%2E",
		"...":              "https://ct.example.com/lookup/domain/...",
		"":                 "https://ct.example.com/lookup/domain/",
	}
	for subject, want := range cases {
		if got := recordLookup.build(srcHost, subject); got != want {
			t.Errorf("%q builds %s, want %s", subject, got, want)
		}
	}
}

func TestAShapeWithoutAQueryHasNoQuestionMark(t *testing.T) {
	// The audit record says "<query omitted>" for a request that has a query; a
	// request that has none must not claim one, and must not grow one.
	b := newSourceBinding("record", sourceServer{host: srcHost, shape: recordLookup}, "example.com")
	if strings.Contains(b.target, "?") {
		t.Fatalf("target %s", b.target)
	}
	req := rawRequest(t, "GET", b.target)
	if got, want := b.detail(req), "source record: GET https://"+srcHost+"/lookup/domain/example.com"; got != want {
		t.Errorf("detail %q, want %q", got, want)
	}
}

func TestABindingOnAPathShapeAdmitsOneURLAndNoNeighbour(t *testing.T) {
	// Several subjects, the same host: a client bound to one cannot be made to ask
	// about another, or to ask a different question of the same server.
	b := newSourceBinding("record", sourceServer{host: srcHost, shape: recordLookup}, "example.com")
	if err := b.admit(rawRequest(t, "GET", b.target)); err != nil {
		t.Fatalf("its own question was refused: %v", err)
	}
	base := "https://" + srcHost + "/lookup/domain/"
	for name, target := range map[string]string{
		"another subject":             base + "example.net",
		"a parent of the subject":     base + "com",
		"a trailing slash":            base + "example.com/",
		"a deeper path":               base + "example.com/extra",
		"a query":                     base + "example.com?x=1",
		"an empty query":              base + "example.com?",
		"a fragment":                  base + "example.com#x",
		"the subject in upper case":   base + "EXAMPLE.COM",
		"another start of the path":   "https://" + srcHost + "/other/domain/example.com",
		"the start of the path alone": base,
		"a dot segment":               base + "../domain/example.com",
		"an escaped slash":            base + "example.com%2Fx",
		"another host":                "https://other.example.net/lookup/domain/example.com",
		"a port":                      "https://" + srcHost + ":8443/lookup/domain/example.com",
		"plain http":                  "http://" + srcHost + "/lookup/domain/example.com",
	} {
		err := b.admit(rawRequest(t, "GET", target))
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %s was admitted (%v)", name, target, err)
		}
	}
	if err := b.admit(rawRequest(t, "HEAD", b.target)); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("a HEAD of its own URL: %v", err)
	}
}
