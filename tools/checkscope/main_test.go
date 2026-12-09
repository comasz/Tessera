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
		{"net/smtp", one("internal/enum/e.go", "package enum\nimport _ \"net/smtp\"\n"), []string{`"net/smtp" is only allowed in internal/transport`}},
		{"net/rpc", one("internal/enum/e.go", "package enum\nimport _ \"net/rpc\"\n"), []string{`"net/rpc" is only allowed in internal/transport`}},
		{"net/textproto", one("internal/enum/e.go", "package enum\nimport _ \"net/textproto\"\n"), []string{`"net/textproto" is only allowed in internal/transport`}},
		{"net/http/httptrace", one("internal/enum/e.go", "package enum\nimport _ \"net/http/httptrace\"\n"), []string{`"net/http/httptrace" is only allowed in internal/transport`}},
		{"x/net/proxy", one("internal/enum/e.go", "package enum\nimport _ \"golang.org/x/net/proxy\"\n"), []string{`"golang.org/x/net/proxy" is only allowed in internal/transport`}},
		{"transport may use the dialing imports", one("internal/transport/t.go",
			"package transport\nimport (\n\t_ \"net/smtp\"\n\t_ \"net/rpc\"\n\t_ \"net/textproto\"\n\t_ \"net/http/httptrace\"\n\t_ \"net/http/httputil\"\n)\n"), nil},
		{"the server package may not use the dialing imports", one("internal/api/s.go",
			"package api\nimport _ \"net/smtp\"\n"), []string{"net/smtp"}},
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

		// crypto/tls may be named for what a handshake returned, but not used to dial.
		{"tls.Dial in a scanner", one("internal/posture/p.go",
			"package posture\nimport \"crypto/tls\"\nvar _ = tls.Dial\n"), []string{"tls.Dial"}},
		{"tls.DialWithDialer in a scanner", one("internal/posture/p.go",
			"package posture\nimport \"crypto/tls\"\nvar _ = tls.DialWithDialer\n"), []string{"tls.DialWithDialer"}},
		{"tls.Dialer in a scanner", one("internal/posture/p.go",
			"package posture\nimport \"crypto/tls\"\nvar _ = &tls.Dialer{}\n"), []string{"tls.Dialer"}},
		{"tls.Client wraps a connection", one("internal/enum/e.go",
			"package enum\nimport \"crypto/tls\"\nvar _ = tls.Client\n"), []string{"tls.Client"}},
		{"tls.QUICClient", one("internal/enum/e.go",
			"package enum\nimport \"crypto/tls\"\nvar _ = tls.QUICClient\n"), []string{"tls.QUICClient"}},
		{"tls dialing under an alias", one("internal/enum/e.go",
			"package enum\nimport t \"crypto/tls\"\nvar _ = t.Dial\n"), []string{"t.Dial"}},
		{"tls.Dial in the server package", one("internal/api/s.go",
			"package api\nimport \"crypto/tls\"\nvar _ = tls.Dial\n"), []string{"tls.Dial"}},
		{"dot import of crypto/tls", one("internal/enum/e.go",
			"package enum\nimport . \"crypto/tls\"\nvar _ = Dial\n"), []string{"crypto/tls", "dot import"}},
		{"reading TLS results is fine", one("internal/posture/p.go",
			"package posture\nimport \"crypto/tls\"\nvar _ = tls.VersionTLS13\nvar _ *tls.ConnectionState\nvar _ = tls.VersionName\n"), nil},
		{"a server may build a tls.Config", one("internal/api/s.go",
			"package api\nimport \"crypto/tls\"\nvar _ = &tls.Config{MinVersion: tls.VersionTLS12}\n"), nil},
		{"transport may use tls", one("internal/transport/t.go",
			"package transport\nimport \"crypto/tls\"\nvar _ = tls.Client\n"), nil},

		// Outside transport syscall may name signals and nothing else, so no
		// socket can be made with it.
		{"syscall.Socket", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.Socket\n"), []string{"syscall.Socket"}},
		{"syscall.Connect", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.Connect\n"), []string{"syscall.Connect"}},
		{"syscall.Sendto", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.Sendto\n"), []string{"syscall.Sendto"}},
		{"syscall.Syscall", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.Syscall\n"), []string{"syscall.Syscall"}},
		{"syscall.RawSyscall6", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.RawSyscall6\n"), []string{"syscall.RawSyscall6"}},
		{"syscall under an alias", one("internal/enum/e.go",
			"package enum\nimport sc \"syscall\"\nvar _ = sc.Socket\n"), []string{"sc.Socket"}},
		{"syscall.RawConn outside transport", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ syscall.RawConn\n"), []string{"syscall.RawConn"}},
		{"syscall.Exec outside transport", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.Exec\n"), []string{"syscall.Exec"}},
		{"dot import of syscall", one("internal/enum/e.go",
			"package enum\nimport . \"syscall\"\nvar _ = Socket\n"), []string{`"syscall"`, "dot import"}},
		{"signals are fine", one("cmd/tessera/main.go",
			"package main\nimport \"syscall\"\nvar _ = []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}\n"), nil},
		{"more signals are fine", one("cmd/tessera/main.go",
			"package main\nimport \"syscall\"\nvar _ = []syscall.Signal{syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGQUIT}\n"), nil},
		{"a name that only starts with SIG is not a signal", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.SIGsocket\n"), []string{"syscall.SIGsocket"}},
		{"error numbers are not signals", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.ECONNREFUSED\nvar _ = syscall.EPOLLIN\n"), []string{"syscall.ECONNREFUSED", "syscall.EPOLLIN"}},
		{"socket constants are not signals", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.AF_INET\n"), []string{"syscall.AF_INET"}},
		{"a bare SIG prefix is not a signal", one("internal/enum/e.go",
			"package enum\nimport \"syscall\"\nvar _ = syscall.SIG\n"), []string{"syscall.SIG"}},
		{"transport may use syscall sockets", one("internal/transport/t.go",
			"package transport\nimport \"syscall\"\nvar _ = syscall.Socket\n"), nil},

		// More ways onto the network from net, even where net may be imported to serve.
		{"net.ResolveTCPAddr looks a name up", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ResolveTCPAddr\n"), []string{"net.ResolveTCPAddr"}},
		{"net.ResolveUDPAddr", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ResolveUDPAddr\n"), []string{"net.ResolveUDPAddr"}},
		{"net.ResolveIPAddr", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ResolveIPAddr\n"), []string{"net.ResolveIPAddr"}},
		{"net.FileConn builds a connection from a descriptor", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.FileConn\n"), []string{"net.FileConn"}},
		{"net.FilePacketConn", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.FilePacketConn\n"), []string{"net.FilePacketConn"}},
		{"net.ListenUDP can send", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ListenUDP\n"), []string{"net.ListenUDP"}},
		{"net.ListenIP can send", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ListenIP\n"), []string{"net.ListenIP"}},
		{"net.ListenUnixgram", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ListenUnixgram\n"), []string{"net.ListenUnixgram"}},
		{"net.ListenMulticastUDP", one("cmd/tessera/main.go",
			"package main\nimport \"net\"\nvar _ = net.ListenMulticastUDP\n"), []string{"net.ListenMulticastUDP"}},
		{"ListenConfig.ListenPacket can send", one("cmd/tessera/main.go",
			"package main\nimport (\n\t\"context\"\n\t\"net\"\n)\nfunc f() {\n\tvar lc net.ListenConfig\n\t_, _ = lc.ListenPacket(context.Background(), \"udp\", \":0\")\n}\n"), []string{"ListenPacket"}},
		{"serving over TCP is fine", one("cmd/tessera/main.go",
			"package main\nimport (\n\t\"context\"\n\t\"net\"\n)\nfunc f() {\n\tvar lc net.ListenConfig\n\t_, _ = lc.Listen(context.Background(), \"tcp\", \"127.0.0.1:0\")\n\t_ = net.ParseIP\n\t_ = net.SplitHostPort\n}\n"), nil},

		// Imports that can dial, other than net itself.
		{"net/rpc/jsonrpc dials", one("internal/enum/e.go",
			"package enum\nimport _ \"net/rpc/jsonrpc\"\n"), []string{"net/rpc/jsonrpc"}},
		{"log/syslog dials", one("internal/enum/e.go",
			"package enum\nimport _ \"log/syslog\"\n"), []string{"log/syslog"}},
		{"net/http/cgi runs programs", one("internal/api/s.go",
			"package api\nimport _ \"net/http/cgi\"\n"), []string{"net/http/cgi"}},
		{"net/http/cgi even in transport", one("internal/transport/t.go",
			"package transport\nimport _ \"net/http/cgi\"\n"), []string{"net/http/cgi"}},
		{"log/syslog in transport", one("internal/transport/t.go",
			"package transport\nimport _ \"log/syslog\"\n"), nil},

		// Anything from outside the standard library and this module is refused
		// outside transport until someone has checked that it cannot dial.
		{"a DNS client library", one("internal/discovery/d.go",
			"package discovery\nimport \"github.com/miekg/dns\"\nvar _ = dns.Client{}\n"), []string{"github.com/miekg/dns", "third-party"}},
		{"an SSH client library", one("internal/enum/e.go",
			"package enum\nimport _ \"golang.org/x/crypto/ssh\"\n"), []string{"golang.org/x/crypto/ssh"}},
		{"x/sys/unix", one("internal/enum/e.go",
			"package enum\nimport \"golang.org/x/sys/unix\"\nvar _ = unix.Socket\n"), []string{"golang.org/x/sys/unix"}},
		{"a third-party package in the server package", one("internal/api/s.go",
			"package api\nimport _ \"google.golang.org/grpc\"\n"), []string{"google.golang.org/grpc"}},
		{"a third-party package under an alias", one("internal/enum/e.go",
			"package enum\nimport d \"github.com/miekg/dns\"\nvar _ = d.Client{}\n"), []string{"github.com/miekg/dns"}},
		{"third-party imports are not checked in tests", one("internal/enum/e_test.go",
			"package enum\nimport _ \"github.com/stretchr/testify/require\"\n"), nil},
		{"transport may import third-party packages", one("internal/transport/t.go",
			"package transport\nimport _ \"github.com/miekg/dns\"\n"), nil},
		{"this module's own packages are fine", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera/internal/transport\"\n"), nil},
		{"the module root package is ours", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera\"\n"), nil},
		{"a module that only starts with ours is not ours", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera-extras/dial\"\n"), []string{"github.com/comasz/tessera-extras/dial"}},
		{"another module under the same owner is not ours", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/other\"\n"), []string{"github.com/comasz/other"}},
		{"standard library packages with a slash are fine", one("internal/enum/e.go",
			"package enum\nimport (\n\t_ \"encoding/json\"\n\t_ \"go/ast\"\n\t_ \"math/rand/v2\"\n)\n"), nil},

		// The walker must not be talked out of looking.
		{"a nested frontend directory is still scanned", one("internal/enum/frontend/f.go",
			"package frontend\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a nested vendor directory is still scanned", one("internal/enum/vendor/f.go",
			"package vendor\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a nested node_modules directory is still scanned", one("internal/enum/node_modules/f.go",
			"package nm\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"frontend/node_modules is not ours", one("frontend/node_modules/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
		{"the top-level node_modules is not ours", one("node_modules/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
		{"the top-level vendor directory is third-party code", one("vendor/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
		{"Go code in frontend is compiled with the module, so it is scanned", one("frontend/dial/d.go",
			"package dial\nimport \"net\"\nvar _ = net.Dial\n"), []string{`"net"`, "net.Dial"}},
		{"a directory that only starts like a skipped one is scanned: .github", one(".github/tools/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a directory that only starts like a skipped one is scanned: vendored", one("vendored/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a directory that only starts like a skipped one is scanned: node_modules2", one("node_modules2/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"a directory that only starts like a skipped one is scanned: frontend/outside", one("frontend/outside/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), []string{"net/http"}},
		{"version control is not scanned", one(".git/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
		{"frontend/.next is not scanned", one("frontend/.next/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},
		{"frontend build output is not scanned", one("frontend/out/x/f.go",
			"package x\nimport \"net/http\"\nvar _ = http.Get\n"), nil},

		// Importing our own packages is fine only if the check has looked at them.
		{"importing our own frontend package", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera/frontend/embed\"\n"), nil},
		{"importing our own node_modules", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera/frontend/node_modules/x\"\n"), []string{"frontend/node_modules/x", "not scanned"}},
		{"importing our own vendor directory", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera/vendor/x\"\n"), []string{"tessera/vendor/x", "not scanned"}},
		{"importing our own top-level node_modules", one("internal/enum/e.go",
			"package enum\nimport _ \"github.com/comasz/tessera/node_modules/x\"\n"), []string{"tessera/node_modules/x", "not scanned"}},

		// Being near the transport, or being a tool, is not an exemption.
		{"a package under transport is not the transport", one("internal/transport/raw/r.go",
			"package raw\nimport \"net\"\nvar _ = net.Dial\n"), []string{`"net"`, "net.Dial"}},
		{"a package under transport may not start programs either", one("internal/transport/raw/r.go",
			"package raw\nimport \"os/exec\"\n"), []string{`"os/exec"`}},
		{"tools are scanned like any package", one("tools/x/main.go",
			"package main\nimport \"os/exec\"\nvar _ = exec.Command\n"), []string{`"os/exec"`}},
		{"a tool cannot be a way round the transport", one("tools/dialer/d.go",
			"package dialer\nimport \"net\"\nvar _ = net.Dial\n"), []string{"net.Dial"}},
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

func TestAReviewedThirdPartyPackageIsAllowed(t *testing.T) {
	const pkg = "example.org/lib/parser"
	src := one("internal/enum/e.go", "package enum\nimport _ \""+pkg+"\"\n")
	if got := scan(t, src); !strings.Contains(got, pkg) {
		t.Fatalf("an unreviewed package should be refused, got:\n%s", got)
	}
	reviewedThirdParty[pkg] = true
	t.Cleanup(func() { delete(reviewedThirdParty, pkg) })
	if got := scan(t, src); got != "" {
		t.Fatalf("a reviewed package should be allowed, got:\n%s", got)
	}
}

func TestNothingIsReviewedByDefault(t *testing.T) {
	// A package gets onto the list by a deliberate edit, after someone has read
	// what it does. If this fails, check that the new entry cannot reach a network.
	for pkg := range reviewedThirdParty {
		t.Errorf("%s is on the reviewed list; remove it here only once its review is recorded", pkg)
	}
}

func TestTheRepositoryIsIntact(t *testing.T) {
	v, err := run("../..")
	if err != nil {
		t.Fatal(err)
	}
	if len(v) > 0 {
		t.Fatalf("the scope chokepoint is not intact:\n%s", strings.Join(v, "\n"))
	}
}

// The lists below are written out on purpose, apart from the tables in main.go,
// so that quietly deleting an entry from a table fails here.

func TestEveryListedWayOutIsRefused(t *testing.T) {
	outside := map[string][]string{
		"net/http": {"Client", "Get", "Post", "PostForm", "Head", "DefaultClient",
			"DefaultTransport", "Transport", "NewRequest", "NewRequestWithContext"},
		"net": {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer",
			"LookupHost", "LookupIP", "LookupAddr", "LookupCNAME", "LookupMX", "LookupNS",
			"LookupSRV", "LookupTXT", "LookupPort", "DefaultResolver", "Resolver", "ListenPacket",
			"ResolveTCPAddr", "ResolveUDPAddr", "ResolveIPAddr", "ResolveUnixAddr",
			"FileConn", "FilePacketConn", "ListenUDP", "ListenIP", "ListenUnixgram", "ListenMulticastUDP"},
		"crypto/tls": {"Dial", "DialWithDialer", "Dialer", "Client", "QUICClient"},
	}
	// Server packages may import net and net/http, so this is the strictest place
	// to ask: only the identifier itself can be what is refused.
	for path, names := range outside {
		for _, name := range names {
			pkg := path[strings.LastIndex(path, "/")+1:]
			src := "package api\nimport \"" + path + "\"\nvar _ = " + pkg + "." + name + "\n"
			if got := scan(t, one("internal/api/s.go", src)); !strings.Contains(got, pkg+"."+name+" makes outbound calls") {
				t.Errorf("%s.%s is not refused in the server package, got:\n%s", pkg, name, got)
			}
		}
	}

	everywhere := map[string][]string{
		"os":      {"StartProcess"},
		"syscall": {"Exec", "ForkExec", "StartProcess"},
	}
	for path, names := range everywhere {
		for _, name := range names {
			src := "package transport\nimport \"" + path + "\"\nvar _ = " + path + "." + name + "\n"
			if got := scan(t, one("internal/transport/t.go", src)); !strings.Contains(got, path+"."+name) {
				t.Errorf("%s.%s is not refused in transport, got:\n%s", path, name, got)
			}
		}
	}
}

func TestEveryListedImportIsRefused(t *testing.T) {
	transportOnly := []string{"net/http/httputil", "net/smtp", "net/rpc", "net/textproto",
		"net/http/httptrace", "net/rpc/jsonrpc", "log/syslog", "golang.org/x/net/proxy"}
	for _, path := range transportOnly {
		if got := scan(t, one("internal/enum/e.go", "package enum\nimport _ \""+path+"\"\n")); !strings.Contains(got, path) {
			t.Errorf("import %s is not refused in a scanner, got:\n%s", path, got)
		}
		if got := scan(t, one("internal/transport/t.go", "package transport\nimport _ \""+path+"\"\n")); got != "" {
			t.Errorf("import %s should be allowed in transport, got:\n%s", path, got)
		}
	}

	never := []string{"os/exec", "plugin", "C", "net/http/cgi"}
	for _, path := range never {
		for _, file := range []string{"internal/enum/e.go", "internal/api/s.go", "internal/transport/t.go"} {
			if got := scan(t, one(file, "package p\nimport _ \""+path+"\"\n")); !strings.Contains(got, path) {
				t.Errorf("import %s is not refused in %s, got:\n%s", path, file, got)
			}
		}
	}

	for _, d := range []string{"//go:linkname", "//go:cgo_ldflag"} {
		for _, file := range []string{"internal/enum/e.go", "internal/transport/t.go"} {
			if got := scan(t, one(file, "package p\n"+d+" a b\nfunc f()\n")); !strings.Contains(got, d[2:]) {
				t.Errorf("%s is not refused in %s, got:\n%s", d, file, got)
			}
		}
	}

	for _, ext := range []string{".s", ".sx", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
		".hxx", ".m", ".mm", ".f", ".for", ".f90", ".swig", ".swigcxx", ".syso", ".S", ".F", ".C", ".H"} {
		got := scan(t, map[string]string{"internal/enum/e.go": "package enum\n", "internal/enum/n" + ext: "x"})
		if !strings.Contains(got, "n"+ext) {
			t.Errorf("a %s file is not refused, got:\n%s", ext, got)
		}
	}
}

func TestADotImportOfAWatchedPackageIsRefused(t *testing.T) {
	for _, path := range []string{"net/http", "net", "crypto/tls", "os", "syscall"} {
		src := "package enum\nimport . \"" + path + "\"\n"
		if got := scan(t, one("internal/enum/e.go", src)); !strings.Contains(got, "dot import") {
			t.Errorf("a dot import of %s is not refused, got:\n%s", path, got)
		}
	}
}

func TestEveryPackageWithListedNamesIsWatched(t *testing.T) {
	// A package that the tables look into must also be protected from a dot
	// import, which would make its names invisible to them.
	for path := range outboundIdents {
		if !watched[path] {
			t.Errorf("%s has refused names but is not in watched", path)
		}
	}
	for path := range neverIdents {
		if !watched[path] {
			t.Errorf("%s has refused names but is not in watched", path)
		}
	}
	for path := range serverOnly {
		if !watched[path] {
			t.Errorf("%s is limited to server packages but is not in watched", path)
		}
	}
	if !watched["syscall"] {
		t.Error("syscall is limited to signals outside transport but is not in watched")
	}
}
