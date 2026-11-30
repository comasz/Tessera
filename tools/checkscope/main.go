// Command checkscope statically verifies that the scope chokepoint is intact:
// no package other than internal/transport may import packages that can make
// outbound network calls, or use their outbound entry points.
//
// Server-side packages (internal/api and cmd/warrant) may import net/http to
// listen and serve, but they may not use any outbound identifier from it.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const transportDir = "internal/transport"

// serverDirs may import net/http and net for serving only.
var serverDirs = []string{"internal/api", "cmd/warrant"}

// alwaysBanned imports are outbound-capable and only allowed in transport.
var alwaysBanned = map[string]bool{
	"net/http/httputil":      true,
	"net/smtp":               true,
	"net/rpc":                true,
	"net/textproto":          true,
	"net/http/httptrace":     true,
	"golang.org/x/net/proxy": true,
}

// serverOnly imports are allowed in serverDirs but not elsewhere.
var serverOnly = map[string]bool{"net/http": true, "net": true}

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

// checkFile returns violations for one parsed file in package directory dir.
func checkFile(fset *token.FileSet, f *ast.File, dir string) []string {
	if under(dir, transportDir) {
		return nil
	}
	var out []string
	local := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := filepath.Base(path)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		local[name] = path
		pos := fset.Position(imp.Pos())
		switch {
		case alwaysBanned[path]:
			out = append(out, fmt.Sprintf("%s: import %q is only allowed in %s", pos, path, transportDir))
		case serverOnly[path] && !isServer(dir):
			out = append(out, fmt.Sprintf("%s: import %q is only allowed in %s and server packages", pos, path, transportDir))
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
		if path, ok := local[id.Name]; ok && outboundIdents[path][sel.Sel.Name] {
			out = append(out, fmt.Sprintf("%s: %s.%s makes outbound calls; use %s", fset.Position(sel.Pos()), id.Name, sel.Sel.Name, transportDir))
		}
		return true
	})
	return out
}

func run(root string) ([]string, error) {
	var violations []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // root is a developer-supplied path for a build tool
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "frontend":
				return filepath.SkipDir
			}
			return nil
		}
		// Tests may use httptest servers; they never reach the real network.
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		// The checker itself is a build tool and never opens connections.
		if under(rel, "tools") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		violations = append(violations, checkFile(fset, f, filepath.ToSlash(filepath.Dir(rel)))...)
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
