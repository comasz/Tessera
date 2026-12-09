// Command checkscope statically verifies that the scope chokepoint is intact:
// no package other than internal/transport may import packages that can make
// outbound network calls, or use their outbound entry points.
//
// Server-side packages (internal/api and cmd/tessera) may import net/http to
// listen and serve, but they may not use any outbound identifier from it.
//
// Some things are refused everywhere, transport included, because they reach
// the network (or run other code that does) without going through any checked
// path: starting other programs, loading plugins, native code and linker tricks.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	transportDir = "internal/transport"
	// modulePath is this module. Anything else from outside the standard
	// library is third-party code.
	modulePath = "github.com/comasz/tessera"
)

// serverDirs may import net/http and net for serving only.
var serverDirs = []string{"internal/api", "cmd/tessera"}

// transportOnly imports are outbound-capable and only allowed in transport.
var transportOnly = set(
	"net/http/httputil",
	"net/smtp",
	"net/rpc",
	"net/textproto",
	"net/http/httptrace",
	"net/rpc/jsonrpc",
	"log/syslog",
	"golang.org/x/net/proxy",
)

// serverOnly imports are allowed in serverDirs but not elsewhere.
var serverOnly = set("net/http", "net")

// neverImports are refused in every package, transport included. Each is a way
// to reach the network, or to run code that does, without any checked path.
var neverImports = map[string]string{
	"os/exec":      "it starts other programs, and their network traffic would not pass the transport",
	"plugin":       "it loads code at run time, and that code could open sockets of its own",
	"C":            "native code can open sockets without passing the transport",
	"net/http/cgi": "it runs other programs, and their network traffic would not pass the transport",
}

// neverIdents are refused in every package, transport included. Keyed by import path.
var neverIdents = map[string]map[string]bool{
	"os":      set("StartProcess"),
	"syscall": set("Exec", "ForkExec", "StartProcess"),
}

// outboundIdents are selectors that are never allowed outside transport,
// even in server packages. Keyed by import path.
var outboundIdents = map[string]map[string]bool{
	"net/http": set("Client", "Get", "Post", "PostForm", "Head", "DefaultClient",
		"DefaultTransport", "Transport", "NewRequest", "NewRequestWithContext"),
	"net": set("Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix",
		"Dialer", "LookupHost", "LookupIP", "LookupAddr", "LookupCNAME",
		"LookupMX", "LookupNS", "LookupSRV", "LookupTXT", "LookupPort",
		"DefaultResolver", "Resolver", "ListenPacket",
		// A name is looked up, or a connection is built from a descriptor made elsewhere.
		"ResolveTCPAddr", "ResolveUDPAddr", "ResolveIPAddr", "ResolveUnixAddr",
		"FileConn", "FilePacketConn",
		// A packet socket can send to any address, so serving does not cover it.
		"ListenUDP", "ListenIP", "ListenUnixgram", "ListenMulticastUDP"),
	// Reading what a handshake returned is fine; making one is the transport's job.
	"crypto/tls": set("Dial", "DialWithDialer", "Dialer", "Client", "QUICClient"),
}

// outboundMethods are method names refused outside transport whatever they are
// called on, because the receiver (a net.ListenConfig, say) cannot be told from
// the selector alone.
var outboundMethods = set("ListenPacket")

// reviewedThirdParty lists packages from outside the standard library and this
// module that may be imported outside transport. Each one has been read to make
// sure it cannot open a connection, start a program or load native code, or is
// a parser that never touches the network. It is empty on purpose: add a
// package here only as a deliberate step, with the review noted in the commit.
var reviewedThirdParty = map[string]bool{}

// syscallAllowed reports whether name may be used from package syscall outside
// transport: signal names and nothing that makes a call, so no socket can be
// made with it.
func syscallAllowed(name string) bool {
	if name == "Signal" {
		return true
	}
	rest, ok := strings.CutPrefix(name, "SIG")
	if !ok || rest == "" {
		return false
	}
	for _, r := range rest {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// thirdParty reports whether importPath is outside the standard library and
// this module.
func thirdParty(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")
	if !strings.Contains(first, ".") {
		return false // the standard library, or "C", which is refused anyway
	}
	return !ours(importPath)
}

func ours(importPath string) bool {
	return importPath == modulePath || strings.HasPrefix(importPath, modulePath+"/")
}

// unscanned reports whether importPath is one of this module's own packages in a
// directory the walk does not read. Importing it would reach code that nothing
// has checked.
func unscanned(importPath string) bool {
	rel, ok := strings.CutPrefix(importPath, modulePath+"/")
	if !ok {
		return false
	}
	for _, d := range skipDirs {
		if under(rel, d) {
			return true
		}
	}
	return false
}

// directives that are refused in every file: they let a package name a symbol
// of another package, or of C, without importing it.
var neverDirectives = []string{"//go:linkname", "//go:cgo_"}

// nativeExts are source files that Go builds with a C, C++, Fortran or assembly
// toolchain, or links as objects. They are compared in lower case, so ".S" and
// ".F" are covered too.
var nativeExts = set(".s", ".sx", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
	".hxx", ".m", ".mm", ".f", ".for", ".f90", ".swig", ".swigcxx", ".syso")

// skipDirs are directories, named from the root of the repository, that hold no
// Go code of ours: version control, installed JavaScript and vendored modules
// (reviewed through reviewedThirdParty), and frontend build output. Only these
// exact paths are skipped. A directory with the same name deeper in the tree, or
// Go code anywhere else, even in frontend or tools, is compiled with the module
// and so is scanned. Importing one of our own packages from a skipped directory
// is refused, since nothing would have checked it.
var skipDirs = []string{".git", "node_modules", "vendor", "frontend/node_modules", "frontend/.next", "frontend/out"}

func skipped(rel string) bool {
	for _, d := range skipDirs {
		if rel == d {
			return true
		}
	}
	return false
}

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

func under(dir, base string) bool {
	return dir == base || strings.HasPrefix(dir, base+"/")
}

func isServer(dir string) bool {
	for _, s := range serverDirs {
		if under(dir, s) {
			return true
		}
	}
	return false
}

// watched is every package whose identifiers the checker looks for. A dot
// import of one would hide them, so it is refused.
func watched(importPath string) bool {
	return serverOnly[importPath] || outboundIdents[importPath] != nil || neverIdents[importPath] != nil ||
		importPath == "syscall"
}

// checkFile returns violations for one parsed file in package directory dir.
func checkFile(fset *token.FileSet, f *ast.File, dir string) []string {
	// Only the package itself is exempt. The tests that guard transport read just
	// that directory, so a package below it would be neither checked nor tested.
	inTransport := dir == transportDir
	var out []string
	add := func(pos token.Pos, format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: %s", fset.Position(pos), fmt.Sprintf(format, args...)))
	}

	local := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := pathpkg.Base(importPath)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		local[name] = importPath

		if why, never := neverImports[importPath]; never {
			add(imp.Pos(), "import %q is not allowed anywhere: %s", importPath, why)
		}
		if name == "." && watched(importPath) {
			add(imp.Pos(), "dot import of %q hides which of its identifiers are used; import it by name", importPath)
		}
		if unscanned(importPath) {
			add(imp.Pos(), "import %q is in a directory that is not scanned, so nothing has checked what it does", importPath)
		}
		if inTransport {
			continue
		}
		switch {
		case transportOnly[importPath]:
			add(imp.Pos(), "import %q is only allowed in %s", importPath, transportDir)
		case serverOnly[importPath] && !isServer(dir):
			add(imp.Pos(), "import %q is only allowed in %s and server packages", importPath, transportDir)
		case thirdParty(importPath) && !reviewedThirdParty[importPath]:
			add(imp.Pos(), "import %q is a third-party package, which is only allowed in %s until it has been reviewed and added to reviewedThirdParty in tools/checkscope", importPath, transportDir)
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := sel.Sel.Name
		id, isIdent := sel.X.(*ast.Ident)
		importPath := ""
		if isIdent {
			importPath = local[id.Name]
		}
		switch {
		case importPath != "" && neverIdents[importPath][name]:
			add(sel.Pos(), "%s.%s starts another program, whose network traffic would not pass the transport", id.Name, name)
		case inTransport:
		case importPath == "syscall" && !syscallAllowed(name):
			add(sel.Pos(), "%s.%s is only allowed in %s; elsewhere syscall may name signals and nothing else", id.Name, name, transportDir)
		case importPath != "" && outboundIdents[importPath][name]:
			add(sel.Pos(), "%s.%s makes outbound calls; use %s", id.Name, name, transportDir)
		case outboundMethods[name]:
			add(sel.Pos(), ".%s can send packets to any address; use %s", name, transportDir)
		}
		return true
	})

	for _, group := range f.Comments {
		for _, c := range group.List {
			for _, d := range neverDirectives {
				if strings.HasPrefix(c.Text, d) {
					add(c.Pos(), "%s lets code reach symbols it did not import, around this check; it is not allowed", strings.Fields(c.Text)[0])
				}
			}
		}
	}
	return out
}

func run(root string) ([]string, error) {
	var violations []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // root is a developer-supplied path for a build tool
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() && skipped(rel) {
			return filepath.SkipDir
		}
		// A link can point at code the walk never visits but the compiler does.
		if d.Type()&fs.ModeSymlink != 0 {
			violations = append(violations, fmt.Sprintf("%s: symlinks are not allowed: they can hide code from this check", rel))
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if nativeExts[strings.ToLower(filepath.Ext(p))] {
			violations = append(violations, fmt.Sprintf("%s: native source files are not allowed: they can open sockets without passing the transport", rel))
			return nil
		}
		// Tests may use httptest servers; they never reach the real network.
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		violations = append(violations, checkFile(fset, f, pathpkg.Dir(rel))...)
		return nil
	})
	sort.Strings(violations)
	return violations, err
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	v, err := run(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check-scope:", err)
		os.Exit(2)
	}
	if len(v) > 0 {
		fmt.Fprintln(os.Stderr, "check-scope: the scope chokepoint is not intact:")
		for _, s := range v {
			fmt.Fprintln(os.Stderr, "  "+s)
		}
		os.Exit(1)
	}
	fmt.Println("check-scope: ok")
}
