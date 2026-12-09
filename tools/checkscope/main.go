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

const transportDir = "internal/transport"

// serverDirs may import net/http and net for serving only.
var serverDirs = []string{"internal/api", "cmd/tessera"}

// transportOnly imports are outbound-capable and only allowed in transport.
var transportOnly = set(
	"net/http/httputil",
	"net/smtp",
	"net/rpc",
	"net/textproto",
	"net/http/httptrace",
	"golang.org/x/net/proxy",
)

// serverOnly imports are allowed in serverDirs but not elsewhere.
var serverOnly = set("net/http", "net")

// neverImports are refused in every package, transport included. Each is a way
// to reach the network, or to run code that does, without any checked path.
var neverImports = map[string]string{
	"os/exec": "it starts other programs, and their network traffic would not pass the transport",
	"plugin":  "it loads code at run time, and that code could open sockets of its own",
	"C":       "native code can open sockets without passing the transport",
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
		"Dialer", "Lookup", "LookupHost", "LookupIP", "LookupAddr", "LookupCNAME",
		"LookupMX", "LookupNS", "LookupSRV", "LookupTXT", "LookupPort",
		"DefaultResolver", "Resolver", "ListenPacket"),
}

// directives that are refused in every file: they let a package name a symbol
// of another package, or of C, without importing it.
var neverDirectives = []string{"//go:linkname", "//go:cgo_"}

// nativeExts are source files that Go builds with a C, C++, Fortran or assembly
// toolchain, or links as objects. They are compared in lower case, so ".S" and
// ".F" are covered too.
var nativeExts = set(".s", ".sx", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
	".hxx", ".m", ".mm", ".f", ".for", ".f90", ".swig", ".swigcxx", ".syso")

// skipTopLevel are directories at the root of the repository that hold no Go
// code of ours. They are skipped only at the root: a directory with the same
// name deeper in the tree is compiled like any other and so is scanned.
var skipTopLevel = set(".git", "node_modules", "vendor", "frontend")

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
	return serverOnly[importPath] || outboundIdents[importPath] != nil || neverIdents[importPath] != nil
}

// checkFile returns violations for one parsed file in package directory dir.
func checkFile(fset *token.FileSet, f *ast.File, dir string) []string {
	inTransport := under(dir, transportDir)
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
		if inTransport {
			continue
		}
		switch {
		case transportOnly[importPath]:
			add(imp.Pos(), "import %q is only allowed in %s", importPath, transportDir)
		case serverOnly[importPath] && !isServer(dir):
			add(imp.Pos(), "import %q is only allowed in %s and server packages", importPath, transportDir)
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		importPath, ok := local[id.Name]
		if !ok {
			return true
		}
		switch {
		case neverIdents[importPath][sel.Sel.Name]:
			add(sel.Pos(), "%s.%s starts another program, whose network traffic would not pass the transport", id.Name, sel.Sel.Name)
		case inTransport:
		case outboundIdents[importPath][sel.Sel.Name]:
			add(sel.Pos(), "%s.%s makes outbound calls; use %s", id.Name, sel.Sel.Name, transportDir)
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
		if d.IsDir() && skipTopLevel[rel] {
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
		// The checker itself is a build tool and never opens connections.
		if under(rel, "tools") {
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
