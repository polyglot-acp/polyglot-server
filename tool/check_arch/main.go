package main

import (
	"bufio"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const modulePrefix = "github.com/polyglot-acp/polyglot-server-yingzao/"

var allowedExternalModules = map[string]bool{
	"github.com/coder/websocket": true,
}

var forbiddenImportPrefixes = []string{
	"database/sql",
	"modernc.org/sqlite",
	"github.com/mattn/go-sqlite3",
	"gorm.io/",
	"github.com/aws/",
	"cloud.google.com/",
}

// Layer rank enforces a strict one-way DAG:
// internal/protocol (0) <- internal/registry (1) <- internal/relay (2) <- cmd/yingzao-relay (3)
var layerRank = map[string]int{
	"internal/protocol": 0,
	"internal/registry": 1,
	"internal/relay":    2,
	"cmd/yingzao-relay": 3,
}

func main() {
	root, err := os.Getwd()
	if err != nil {
		fatalf("getwd: %v", err)
	}

	var violations []string
	violations = append(violations, checkGoMod(filepath.Join(root, "go.mod"))...)
	violations = append(violations, checkWorkflows(filepath.Join(root, ".github", "workflows"))...)

	pkgCount, astViolations := checkPackages(root)
	violations = append(violations, astViolations...)

	if len(violations) > 0 {
		sort.Strings(violations)
		fmt.Fprintln(os.Stderr, "Yingzao Relay architecture gate FAILED:")
		for _, v := range violations {
			fmt.Fprintf(os.Stderr, "  - %s\n", v)
		}
		os.Exit(1)
	}

	fmt.Printf(
		"Yingzao Relay architecture gate PASSED (%d Go package(s), strict one-way DAG, zero DB coupling, closed go.mod budget).\n",
		pkgCount,
	)
}

func checkGoMod(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return []string{fmt.Sprintf("go.mod unreadable: %v", err)}
	}
	defer f.Close()

	var violations []string
	inRequireBlock := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}
		var modPath string
		if inRequireBlock {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				modPath = fields[0]
			}
		} else if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				modPath = fields[1]
			}
		}
		if modPath != "" && !allowedExternalModules[modPath] {
			violations = append(violations, fmt.Sprintf("go.mod dependency %q is outside closed budget", modPath))
		}
	}
	if err := scanner.Err(); err != nil {
		violations = append(violations, fmt.Sprintf("go.mod scan error: %v", err))
	}
	return violations
}

func checkWorkflows(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("missing workflows directory %s: %v", dir, err)}
	}
	var violations []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "container.yml" || name == "release.yml" {
			violations = append(violations, fmt.Sprintf("forbidden legacy release workflow %s present on yingzao branch", name))
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			violations = append(violations, fmt.Sprintf("cannot read workflow %s: %v", name, err))
			continue
		}
		content := string(raw)
		if strings.Contains(content, "tags:") && strings.Contains(content, "v*") {
			violations = append(violations, fmt.Sprintf("workflow %s must not declare legacy v* tag triggers", name))
		}
	}
	return violations
}

func checkPackages(root string) (int, []string) {
	var violations []string
	seenPackages := map[string]bool{}
	fset := token.NewFileSet()

	for _, scanDir := range []string{"cmd", "internal"} {
		absDir := filepath.Join(root, scanDir)
		if _, err := os.Stat(absDir); err != nil {
			continue
		}
		err := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			relFile, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relPkg := filepath.ToSlash(filepath.Dir(relFile))
			seenPackages[relPkg] = true

			srcRank, known := layerRank[relPkg]
			if !known {
				violations = append(violations, fmt.Sprintf("%s: package %q is not registered in architecture layer DAG", filepath.ToSlash(relFile), relPkg))
				return nil
			}

			astFile, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				violations = append(violations, fmt.Sprintf("%s: Go parse error: %v", filepath.ToSlash(relFile), parseErr))
				return nil
			}

			for _, imp := range astFile.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				for _, bad := range forbiddenImportPrefixes {
					if impPath == bad || strings.HasPrefix(impPath, bad) {
						violations = append(violations, fmt.Sprintf("%s: forbidden stateful/cloud import %q", filepath.ToSlash(relFile), impPath))
					}
				}

				// Pure layers (protocol & registry) must never import networking/HTTP/WebSocket packages.
				if srcRank <= 1 {
					if impPath == "net" || strings.HasPrefix(impPath, "net/") || strings.HasPrefix(impPath, "github.com/coder/websocket") {
						violations = append(violations, fmt.Sprintf("%s: pure layer %q must not import transport package %q", filepath.ToSlash(relFile), relPkg, impPath))
					}
				}

				if strings.HasPrefix(impPath, modulePrefix) {
					targetPkg := strings.TrimPrefix(impPath, modulePrefix)
					dstRank, ok := layerRank[targetPkg]
					if !ok {
						violations = append(violations, fmt.Sprintf("%s: imports unregistered internal package %q", filepath.ToSlash(relFile), targetPkg))
						continue
					}
					if dstRank >= srcRank {
						violations = append(violations, fmt.Sprintf("%s: layer violation %q (rank %d) -> %q (rank %d)", filepath.ToSlash(relFile), relPkg, srcRank, targetPkg, dstRank))
					}
				}
			}
			return nil
		})
		if err != nil {
			violations = append(violations, fmt.Sprintf("walk %s: %v", scanDir, err))
		}
	}

	return len(seenPackages), violations
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
