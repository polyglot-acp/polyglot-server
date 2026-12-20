package internal_test

import (
	"bufio"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	modulePrefix        = "github.com/polyglot-acp/polyglot-server/"
	maxProductionGoLOC  = 1500
	architectureDocHint = "see AGENTS.md and docs/architecture.md"
)

// forbiddenCloudSDKPrefixes prevents vendor lock-in and keeps polyglot-server
// cloud-agnostic and FROM-scratch portable (ADR 0001).
var forbiddenCloudSDKPrefixes = []string{
	"github.com/aws/aws-sdk-go",
	"cloud.google.com/go/",
	"github.com/Azure/azure-sdk-for-go",
	"github.com/aliyun/",
	"github.com/alibabacloud-go/",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("expected go.mod at repo root %q: %v", root, err)
	}
	return root
}

func walkProductionGoFiles(t *testing.T, root string, fn func(relPath string, fullPath string)) {
	t.Helper()
	for _, top := range []string{"internal", "ext", "cmd"} {
		base := filepath.Join(root, top)
		if _, err := os.Stat(base); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			fn(filepath.ToSlash(rel), path)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
}

func parseImports(t *testing.T, fullPath string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fullPath, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse imports %s: %v", fullPath, err)
	}
	out := make([]string, 0, len(file.Imports))
	for _, imp := range file.Imports {
		out = append(out, strings.Trim(imp.Path.Value, `"`))
	}
	return out
}

func countLines(t *testing.T, fullPath string) int {
	t.Helper()
	f, err := os.Open(fullPath)
	if err != nil {
		t.Fatalf("open %s: %v", fullPath, err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", fullPath, err)
	}
	return n
}

func TestArchitectureImportBoundaries(t *testing.T) {
	root := repoRoot(t)

	// Strict DAG for frozen Core packages under internal/.
	allowedCoreLocalImports := map[string]map[string]bool{
		"internal/protocol": {},
		"internal/db":       {},
		"internal/auth": {
			"internal/db": true,
		},
		"internal/hub": {
			"internal/auth":     true,
			"internal/protocol": true,
		},
	}

	walkProductionGoFiles(t, root, func(relPath, fullPath string) {
		imports := parseImports(t, fullPath)
		parts := strings.Split(relPath, "/")
		if len(parts) < 2 {
			return
		}
		topDir := parts[0]
		topPkg := parts[0] + "/" + parts[1]

		// Enforce frozen Core membership and directory structure BEFORE checking
		// imports so stdlib-only or unknown packages cannot slip past fail-open.
		if topDir == "internal" {
			if len(parts) < 3 {
				t.Errorf("production Go file %s must live inside a Core package directory under internal/ (%s)", relPath, architectureDocHint)
				return
			}
			if _, known := allowedCoreLocalImports[topPkg]; !known {
				t.Errorf("unknown Core package %q in %s; internal/ is frozen Core — move new capabilities to ext/ or register explicit DAG rules in internal/architecture_boundary_test.go (%s)", topPkg, relPath, architectureDocHint)
			}
		} else if topDir == "ext" && len(parts) < 3 {
			t.Errorf("production Go file %s must live inside an extension directory under ext/<capability>/ (%s)", relPath, architectureDocHint)
			return
		}

		for _, imp := range imports {
			for _, vendorPrefix := range forbiddenCloudSDKPrefixes {
				if strings.HasPrefix(imp, vendorPrefix) {
					t.Errorf("%s imports forbidden cloud vendor SDK %q (ADR 0001 requires cloud-agnostic control plane; %s)", relPath, imp, architectureDocHint)
				}
			}

			if !strings.HasPrefix(imp, modulePrefix) {
				continue
			}
			localImp := strings.TrimPrefix(imp, modulePrefix)

			switch topDir {
			case "internal":
				if strings.HasPrefix(localImp, "ext/") || strings.HasPrefix(localImp, "cmd/") {
					t.Errorf("Core package %s must not import %q (%s)", relPath, localImp, architectureDocHint)
					continue
				}
				if allowed, known := allowedCoreLocalImports[topPkg]; known {
					if localImp == topPkg || strings.HasPrefix(localImp, topPkg+"/") {
						continue
					}
					if !allowed[localImp] {
						t.Errorf("Core package %s (%s) must not import %q (%s)", relPath, topPkg, localImp, architectureDocHint)
					}
				}

			case "ext":
				if strings.HasPrefix(localImp, "cmd/") {
					t.Errorf("Extension %s must not import %q (%s)", relPath, localImp, architectureDocHint)
					continue
				}
				if strings.HasPrefix(localImp, "ext/") {
					impParts := strings.Split(localImp, "/")
					impRoot := impParts[0] + "/" + impParts[1]
					if impRoot != topPkg {
						t.Errorf("Extension %s (%s) must not cross-import sibling extension %q; wire via Deps in cmd/polyglot-server (%s)", relPath, topPkg, localImp, architectureDocHint)
					}
				}
			}
		}
	})
}

func TestProductionGoFileSizeRatchet(t *testing.T) {
	root := repoRoot(t)

	walkProductionGoFiles(t, root, func(relPath, fullPath string) {
		loc := countLines(t, fullPath)
		if loc > maxProductionGoLOC {
			t.Errorf("%s has %d LOC (limit %d); split along domain responsibilities within the package (%s)", relPath, loc, maxProductionGoLOC, architectureDocHint)
		}
	})
}

func TestTopLevelPackageReadmesPresent(t *testing.T) {
	root := repoRoot(t)

	for _, group := range []string{"internal", "ext"} {
		entries, err := os.ReadDir(filepath.Join(root, group))
		if err != nil {
			t.Fatalf("readdir %s: %v", group, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() || strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" {
				continue
			}
			readme := filepath.Join(root, group, name, "README.md")
			info, err := os.Stat(readme)
			if err != nil || info.IsDir() {
				t.Errorf("top-level package %s/%s is missing README.md (%s)", group, name, architectureDocHint)
			}
		}
	}
}
