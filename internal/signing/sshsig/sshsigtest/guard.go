package sshsigtest

import (
	"bufio"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// OnlyTestsImport fails t if a program could link the package at importPath.
// Test-support packages such as this one link testing and hold private keys
// that anyone can compute, so only test files may import them.
//
// It walks the module that holds the working directory. A Go file that is not
// a test may import the package only if it is in another test-support
// package, a directory whose name ends in "test", and then that package is
// held to the same rule, and so on: whatever imports it, however indirectly,
// is a test.
func OnlyTestsImport(t testing.TB, importPath string) {
	t.Helper()
	root, module, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	bad, looked, err := nonTestImporters(root, module, importPath)
	if err != nil {
		t.Fatal(err)
	}
	if looked < 10 {
		t.Fatalf("only %d Go files were looked at: the walk did not cover the module", looked)
	}
	for _, file := range bad {
		t.Errorf("%s is not a test file, and imports %s or a test-support package that imports it", file, importPath)
	}
}

// nonTestImporters returns the Go files under root, the directory of the
// module whose path is module, that break the rule of OnlyTestsImport for
// importPath, and how many files that are not tests it looked at.
func nonTestImporters(root, module, importPath string) (bad []string, looked int, err error) {
	// Every Go file of the module that is not a test, with its package's
	// import path and its imports.
	type source struct {
		file, pkg string
		imports   []string
	}
	var files []source
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Hidden directories hold no source of ours, and a directory
			// with a go.mod of its own is another module, which cannot
			// import an internal package of this one.
			if p != root {
				if strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(p))
		if err != nil {
			return err
		}
		s := source{file: p, pkg: path.Join(module, filepath.ToSlash(rel))}
		for _, spec := range f.Imports {
			imported, _ := strconv.Unquote(spec.Path.Value)
			s.imports = append(s.imports, imported)
		}
		files = append(files, s)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	// The packages held to the rule: importPath, and each test-support
	// package that imports one of them.
	held := map[string]bool{importPath: true}
	importsHeld := func(s source) bool {
		for _, imported := range s.imports {
			if held[imported] {
				return true
			}
		}
		return false
	}
	for grown := true; grown; {
		grown = false
		for _, s := range files {
			if !held[s.pkg] && strings.HasSuffix(path.Base(s.pkg), "test") && importsHeld(s) {
				held[s.pkg] = true
				grown = true
			}
		}
	}
	for _, s := range files {
		if !held[s.pkg] && importsHeld(s) {
			bad = append(bad, s.file)
		}
	}
	return bad, len(files), nil
}

// moduleRoot returns the directory of the go.mod that holds the working
// directory, and the module path it declares.
func moduleRoot() (dir, module string, err error) {
	dir, err = os.Getwd()
	if err != nil {
		return "", "", err
	}
	for {
		f, err := os.Open(filepath.Join(dir, "go.mod"))
		if err == nil {
			defer f.Close()
			lines := bufio.NewScanner(f)
			for lines.Scan() {
				if rest, found := strings.CutPrefix(strings.TrimSpace(lines.Text()), "module "); found {
					return dir, strings.Trim(strings.TrimSpace(rest), `"`), nil
				}
			}
			return "", "", errors.New(filepath.Join(dir, "go.mod") + " declares no module")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", errors.New("no go.mod above the working directory")
		}
		dir = parent
	}
}
