package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, src string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name string
		file string
		src  string
		bad  string // substring expected in violations; empty means clean
	}{
		{"transport may use http", "internal/transport/c.go",
			"package transport\nimport \"net/http\"\nvar _ = http.Get\n", ""},
		{"scanner importing net/http", "internal/enum/e.go",
			"package enum\nimport \"net/http\"\nvar _ = http.StatusOK\n", "net/http"},
		{"scanner importing net", "internal/posture/p.go",
			"package posture\nimport \"net\"\nvar _ net.IP\n", `"net"`},
		{"aliased import still caught", "internal/discovery/d.go",
			"package discovery\nimport h \"net/http\"\nvar _ = h.Get\n", "net/http"},
		{"api may serve", "internal/api/s.go",
			"package api\nimport \"net/http\"\nvar _ http.Handler\n", ""},
		{"api may not dial out", "internal/api/s.go",
			"package api\nimport \"net/http\"\nvar _ = http.DefaultClient\n", "http.DefaultClient"},
		{"api may not use Dial", "internal/api/s.go",
			"package api\nimport \"net\"\nvar _ = net.Dial\n", "net.Dial"},
		{"httputil banned", "internal/api/s.go",
			"package api\nimport _ \"net/http/httputil\"\n", "httputil"},
		{"tests are exempt", "internal/enum/e_test.go",
			"package enum\nimport \"net/http/httptest\"\nvar _ = httptest.NewServer\n", ""},
		{"net/netip is not outbound", "internal/authz/a.go",
			"package authz\nimport \"net/netip\"\nvar _ netip.Addr\n", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.file, tc.src)
			v, err := run(root)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(v, "\n")
			if tc.bad == "" && got != "" {
				t.Fatalf("expected clean, got:\n%s", got)
			}
			if tc.bad != "" && !strings.Contains(got, tc.bad) {
				t.Fatalf("expected violation containing %q, got:\n%s", tc.bad, got)
			}
		})
	}
}
