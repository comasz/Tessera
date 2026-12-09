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

// scan writes the files under a fresh root and returns the violations joined.
func scan(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, src := range files {
		write(t, root, rel, src)
	}
	v, err := run(root)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(v, "\n")
}

func one(file, src string) map[string]string { return map[string]string{file: src} }

func TestRun(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		bad   []string // every substring must appear in the violations; none means clean
	}{
		{"transport may use http", one("internal/transport/c.go",
			"package transport\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
		{"scanner importing net/http", one("internal/enum/e.go",
			"package enum\nimport \"net/http\"\nvar _ = http.StatusOK\n"), []string{"net/http"}},
		{"scanner importing net", one("internal/posture/p.go",
			"package posture\nimport \"net\"\nvar _ net.IP\n"), []string{`"net"`}},
		{"aliased import still caught", one("internal/discovery/d.go",
			"package discovery\nimport h \"net/http\"\nvar _ = h.Get\n"), []string{"net/http"}},
		{"api may serve", one("internal/api/s.go",
			"package api\nimport \"net/http\"\nvar _ http.Handler\n"), nil},
		{"api may not dial out", one("internal/api/s.go",
			"package api\nimport \"net/http\"\nvar _ = http.DefaultClient\n"), []string{"http.DefaultClient"}},
		{"api may not use Dial", one("internal/api/s.go",
			"package api\nimport \"net\"\nvar _ = net.Dial\n"), []string{"net.Dial"}},
		{"httputil banned", one("internal/api/s.go",
			"package api\nimport _ \"net/http/httputil\"\n"), []string{"httputil"}},
		{"tests are exempt", one("internal/enum/e_test.go",
			"package enum\nimport \"net/http/httptest\"\nvar _ = httptest.NewServer\n"), nil},
		{"net/netip is not outbound", one("internal/authz/a.go",
			"package authz\nimport \"net/netip\"\nvar _ netip.Addr\n"), nil},

		// Starting another program moves the traffic out of the transport's sight.
		{"os/exec in a scanner", one("internal/enum/e.go",
			"package enum\nimport \"os/exec\"\nvar _ = exec.Command\n"), []string{`"os/exec"`}},
		{"os/exec aliased", one("internal/enum/e.go",
			"package enum\nimport sh \"os/exec\"\nvar _ = sh.Command\n"), []string{`"os/exec"`}},
		{"os/exec blank import", one("internal/enum/e.go",
			"package enum\nimport _ \"os/exec\"\n"), []string{`"os/exec"`}},
		{"os/exec in the server package", one("cmd/tessera/main.go",
			"package main\nimport \"os/exec\"\nvar _ = exec.Command\n"), []string{`"os/exec"`}},
		{"os/exec even in transport", one("internal/transport/x.go",
			"package transport\nimport \"os/exec\"\nvar _ = exec.Command\n"), []string{`"os/exec"`}},
		{"os.StartProcess in a scanner", one("internal/enum/e.go",
			"package enum\nimport \"os\"\nvar _ = os.StartProcess\n"), []string{"os.StartProcess"}},
		{"os.StartProcess even in transport", one("internal/transport/x.go",
			"package transport\nimport \"os\"\nvar _ = os.StartProcess\n"), []string{"os.StartProcess"}},
		{"os.StartProcess aliased", one("internal/enum/e.go",
			"package enum\nimport o \"os\"\nvar _ = o.StartProcess\n"), []string{"o.StartProcess"}},
		{"other os use is fine", one("internal/enum/e.go",
			"package enum\nimport \"os\"\nvar _ = os.ReadFile\n"), nil},
		{"syscall.Exec even in transport", one("internal/transport/x.go",
			"package transport\nimport \"syscall\"\nvar _ = syscall.Exec\n"), []string{"syscall.Exec"}},
		{"syscall.ForkExec even in transport", one("internal/transport/x.go",
			"package transport\nimport \"syscall\"\nvar _ = syscall.ForkExec\n"), []string{"syscall.ForkExec"}},
		{"syscall.RawConn is fine in transport", one("internal/transport/x.go",
			"package transport\nimport \"syscall\"\nvar _ syscall.RawConn\n"), nil},
		{"plugin loads code", one("internal/enum/e.go",
			"package enum\nimport \"plugin\"\nvar _ = plugin.Open\n"), []string{`"plugin"`}},

		// Native code reaches sockets without importing anything.
		{"cgo import", one("internal/enum/e.go",
			"package enum\n/*\n#include <sys/socket.h>\n*/\nimport \"C\"\n"), []string{`"C"`}},
		{"cgo import even in transport", one("internal/transport/x.go",
			"package transport\nimport \"C\"\n"), []string{`"C"`}},
		{"linkname", one("internal/enum/e.go",
			"package enum\nimport _ \"unsafe\"\n//go:linkname dial net.socket\nfunc dial()\n"), []string{"go:linkname"}},
		{"linkname even in transport", one("internal/transport/x.go",
			"package transport\nimport _ \"unsafe\"\n//go:linkname dial net.socket\nfunc dial()\n"), []string{"go:linkname"}},
		{"cgo directive", one("internal/enum/e.go",
			"package enum\n//go:cgo_import_dynamic libc_socket socket \"libc.so\"\nfunc f()\n"), []string{"go:cgo_import_dynamic"}},
		{"ordinary go directives are fine", one("internal/enum/e.go",
			"package enum\n//go:noinline\nfunc f() {}\n//go:generate echo hi\n"), nil},
		{"prose that mentions a directive is fine", one("internal/enum/e.go",
			"package enum\n// Never write go:linkname here.\nfunc f() {}\n"), nil},
		{"assembly file", map[string]string{
			"internal/enum/e.go": "package enum\n",
			"internal/enum/e.s":  "TEXT ·f(SB),0,$0\n\tRET\n",
		}, []string{"e.s", "native"}},
		{"c file", map[string]string{
			"internal/enum/e.go": "package enum\n",
			"internal/enum/e.c":  "int x;\n",
		}, []string{"e.c", "native"}},
		{"c header even in transport", map[string]string{
			"internal/transport/x.go": "package transport\n",
			"internal/transport/x.h":  "int x;\n",
		}, []string{"x.h", "native"}},
		{"assembly file with a capital extension", map[string]string{
			"internal/enum/e.go": "package enum\n",
			"internal/enum/e.S":  "ret\n",
		}, []string{"e.S", "native"}},
		{"object file", map[string]string{
			"internal/enum/e.go":   "package enum\n",
			"internal/enum/e.syso": "x",
		}, []string{"e.syso"}},

		// A dot import hides which identifiers are used, so the selector check
		// cannot see them.
		{"dot import of net/http in the server package", one("internal/api/s.go",
			"package api\nimport . \"net/http\"\nvar _ = DefaultClient\n"), []string{"net/http", "dot import"}},
		{"dot import of net in the server package", one("cmd/tessera/main.go",
			"package main\nimport . \"net\"\nvar _ = Dial\n"), []string{`"net"`, "dot import"}},
		{"dot import of os hides StartProcess", one("internal/enum/e.go",
			"package enum\nimport . \"os\"\nvar _ = StartProcess\n"), []string{`"os"`, "dot import"}},
		{"dot import of an unrelated package is fine", one("internal/enum/e.go",
			"package enum\nimport . \"strings\"\nvar _ = ToUpper\n"), nil},

		// The walker must not be talked out of looking.
		{"a nested frontend directory is still scanned", one("internal/enum/frontend/f.go",
			"package frontend\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a nested vendor directory is still scanned", one("internal/enum/vendor/f.go",
			"package vendor\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a nested node_modules directory is still scanned", one("internal/enum/node_modules/f.go",
			"package nm\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"the top-level frontend directory is not Go code", one("frontend/node_modules/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, tc.files)
			if len(tc.bad) == 0 && got != "" {
				t.Fatalf("expected clean, got:\n%s", got)
			}
			for _, want := range tc.bad {
				if !strings.Contains(got, want) {
					t.Fatalf("expected a violation containing %q, got:\n%s", want, got)
				}
			}
		})
	}
}

func TestTheToolsDirectoryIsLeftAlone(t *testing.T) {
	got := scan(t, one("tools/x/main.go", "package main\nimport \"os/exec\"\nvar _ = exec.Command\n"))
	if got != "" {
		t.Fatalf("tools are build tools and are not scanned, got:\n%s", got)
	}
}

func TestSymlinksAreRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "x.go", "package x\nimport \"net/http\"\nvar _ = http.Get\n")
	write(t, root, "internal/enum/e.go", "package enum\n")
	if err := os.Symlink(outside, filepath.Join(root, "internal", "hidden")); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "x.go"), filepath.Join(root, "internal", "enum", "link.go")); err != nil {
		t.Fatal(err)
	}
	v, err := run(root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(v, "\n")
	for _, want := range []string{"internal/hidden", "internal/enum/link.go", "symlink"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected a violation containing %q, got:\n%s", want, got)
		}
	}
}

func TestAFileThatDoesNotParseStopsTheRun(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/enum/e.go", "package enum\nfunc {\n")
	if _, err := run(root); err == nil {
		t.Fatal("a file the checker cannot read must fail the run, not pass it")
	}
}
