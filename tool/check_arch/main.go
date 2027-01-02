package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const expectedModulePath = "github.com/polyglot-acp/polyglot-server-yingzao"
const modulePrefix = expectedModulePath + "/"

var allowedExternalModules = map[string]bool{
	"github.com/coder/websocket": true,
}

// Layer rank enforces a strict one-way DAG:
// internal/protocol (0) <- internal/registry (1) <- internal/relay (2) <- cmd/yingzao-relay (3)
var layerRank = map[string]int{
	"internal/protocol": 0,
	"internal/registry": 1,
	"internal/relay":    2,
	"cmd/yingzao-relay": 3,
}

type goModJSON struct {
	Module struct {
		Path string `json:"Path"`
	} `json:"Module"`
	Require []struct {
		Path     string `json:"Path"`
		Version  string `json:"Version"`
		Indirect bool   `json:"Indirect"`
	} `json:"Require"`
	Replace []struct {
		Old struct {
			Path string `json:"Path"`
		} `json:"Old"`
		New struct {
			Path string `json:"Path"`
		} `json:"New"`
	} `json:"Replace"`
}

func main() {
	root, err := os.Getwd()
	if err != nil {
		fatalf("getwd: %v", err)
	}

	var violations []string
	violations = append(violations, checkGoMod(root)...)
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
		"Yingzao Relay architecture gate PASSED (%d Go package(s), strict one-way DAG, zero DB coupling, closed go.mod budget, yingzao/** CI isolation).\n",
		pkgCount,
	)
}

func checkGoMod(root string) []string {
	cmd := exec.Command("go", "mod", "edit", "-json")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return []string{fmt.Sprintf("go mod edit -json failed: %v (%s)", err, strings.TrimSpace(stderr.String()))}
	}

	var parsed goModJSON
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return []string{fmt.Sprintf("go mod edit -json parse error: %v", err)}
	}

	var violations []string
	if parsed.Module.Path != expectedModulePath {
		violations = append(violations, fmt.Sprintf("go.mod module path %q must be %q", parsed.Module.Path, expectedModulePath))
	}
	for _, req := range parsed.Require {
		if !allowedExternalModules[req.Path] {
			violations = append(violations, fmt.Sprintf("go.mod require %q is outside closed dependency budget", req.Path))
		}
	}
	for _, rep := range parsed.Replace {
		violations = append(violations, fmt.Sprintf("go.mod replace directive (%q -> %q) is forbidden under closed dependency budget", rep.Old.Path, rep.New.Path))
	}
	return violations
}

// checkWorkflows parses GitHub Actions workflow YAML event triggers structurally
// and rejects any workflow that can trigger outside `yingzao/**` branches.
func checkWorkflows(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("missing workflows directory %s: %v", dir, err)}
	}
	var violations []string
	workflowFiles := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		workflowFiles++
		if name == "container.yml" || name == "release.yml" {
			violations = append(violations, fmt.Sprintf("forbidden legacy release workflow %s present on yingzao branch", name))
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			violations = append(violations, fmt.Sprintf("cannot read workflow %s: %v", name, err))
			continue
		}
		violations = append(violations, checkWorkflowTriggers(name, string(raw))...)
	}
	if workflowFiles == 0 {
		violations = append(violations, "no workflow files found under .github/workflows")
	}
	return violations
}

func checkWorkflowTriggers(filename, content string) []string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	onIdx := -1
	for i, raw := range lines {
		line := stripYAMLComment(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := countLeadingSpaces(line)
		if indent == 0 && (strings.HasPrefix(line, "on:") || strings.HasPrefix(line, "\"on\":") || strings.HasPrefix(line, "'on':")) {
			onIdx = i
			break
		}
	}
	if onIdx < 0 {
		return []string{fmt.Sprintf("workflow %s: missing top-level `on:` trigger block", filename)}
	}

	onLine := stripYAMLComment(lines[onIdx])
	colonPos := strings.Index(onLine, ":")
	rest := strings.TrimSpace(onLine[colonPos+1:])
	if rest != "" {
		// Inline `on: push` or `on: [push, pull_request]` fires on ALL branches and tags.
		return []string{fmt.Sprintf("workflow %s: inline `on: %s` is forbidden (must restrict push/pull_request to yingzao/** branches)", filename, rest)}
	}

	// Collect all lines belonging to the top-level `on:` mapping.
	var onLines []string
	for i := onIdx + 1; i < len(lines); i++ {
		line := stripYAMLComment(lines[i])
		if strings.TrimSpace(line) == "" {
			continue
		}
		if countLeadingSpaces(line) == 0 {
			break
		}
		onLines = append(onLines, line)
	}
	if len(onLines) == 0 {
		return []string{fmt.Sprintf("workflow %s: empty `on:` trigger block", filename)}
	}

	eventIndent := countLeadingSpaces(onLines[0])
	var violations []string
	eventCount := 0

	i := 0
	for i < len(onLines) {
		line := onLines[i]
		indent := countLeadingSpaces(line)
		if indent != eventIndent {
			violations = append(violations, fmt.Sprintf("workflow %s: unexpected indentation in `on:` block: %q", filename, strings.TrimSpace(line)))
			i++
			continue
		}
		trimmed := strings.TrimSpace(line)
		cIdx := strings.Index(trimmed, ":")
		if cIdx < 0 {
			violations = append(violations, fmt.Sprintf("workflow %s: invalid `on:` entry %q", filename, trimmed))
			i++
			continue
		}
		eventName := strings.Trim(strings.TrimSpace(trimmed[:cIdx]), `"'`)
		eventInline := strings.TrimSpace(trimmed[cIdx+1:])
		eventCount++

		var subLines []string
		i++
		for i < len(onLines) && countLeadingSpaces(onLines[i]) > eventIndent {
			subLines = append(subLines, onLines[i])
			i++
		}

		if eventName == "workflow_dispatch" {
			// Manual dispatch is safe; no branch filter required.
			continue
		}
		if eventName != "push" && eventName != "pull_request" {
			violations = append(violations, fmt.Sprintf("workflow %s: event %q is forbidden on yingzao branch (allowed: push, pull_request, workflow_dispatch)", filename, eventName))
			continue
		}
		if eventInline != "" {
			violations = append(violations, fmt.Sprintf("workflow %s: event %q must declare explicit `branches:` restricted to yingzao/**", filename, eventName))
			continue
		}
		violations = append(violations, checkEventBranchFilter(filename, eventName, subLines)...)
	}

	if eventCount == 0 {
		violations = append(violations, fmt.Sprintf("workflow %s: no events declared under `on:`", filename))
	}
	return violations
}

func checkEventBranchFilter(filename, eventName string, subLines []string) []string {
	if len(subLines) == 0 {
		return []string{fmt.Sprintf("workflow %s: event %q has no branch filter (triggers on all branches and tags)", filename, eventName)}
	}
	keyIndent := countLeadingSpaces(subLines[0])
	var violations []string
	var branches []string
	sawBranchesKey := false

	i := 0
	for i < len(subLines) {
		line := subLines[i]
		indent := countLeadingSpaces(line)
		if indent != keyIndent {
			violations = append(violations, fmt.Sprintf("workflow %s (%s): unexpected indentation %q", filename, eventName, strings.TrimSpace(line)))
			i++
			continue
		}
		trimmed := strings.TrimSpace(line)
		cIdx := strings.Index(trimmed, ":")
		if cIdx < 0 {
			violations = append(violations, fmt.Sprintf("workflow %s (%s): invalid filter line %q", filename, eventName, trimmed))
			i++
			continue
		}
		key := strings.Trim(strings.TrimSpace(trimmed[:cIdx]), `"'`)
		val := strings.TrimSpace(trimmed[cIdx+1:])

		var childLines []string
		i++
		for i < len(subLines) && countLeadingSpaces(subLines[i]) > keyIndent {
			childLines = append(childLines, subLines[i])
			i++
		}

		switch key {
		case "branches":
			sawBranchesKey = true
			if val != "" {
				parsed, ok := parseYAMLFlowSequence(val)
				if !ok {
					violations = append(violations, fmt.Sprintf("workflow %s (%s): unsupported inline branches syntax %q", filename, eventName, val))
				} else {
					branches = append(branches, parsed...)
				}
			}
			for _, cl := range childLines {
				item := strings.TrimSpace(cl)
				if !strings.HasPrefix(item, "- ") {
					violations = append(violations, fmt.Sprintf("workflow %s (%s): invalid branches list item %q", filename, eventName, item))
					continue
				}
				branches = append(branches, unquoteYAMLScalar(strings.TrimSpace(item[2:])))
			}
		case "paths", "paths-ignore", "types":
			// Narrowing filters are allowed alongside branches.
		default:
			// Reject tags, tags-ignore, branches-ignore, or unknown triggers.
			violations = append(violations, fmt.Sprintf("workflow %s (%s): filter key %q is forbidden (only explicit `branches:` under yingzao/** is permitted)", filename, eventName, key))
		}
	}

	if !sawBranchesKey || len(branches) == 0 {
		violations = append(violations, fmt.Sprintf("workflow %s (%s): missing non-empty `branches:` filter restricted to yingzao/**", filename, eventName))
		return violations
	}
	for _, br := range branches {
		if !isYingzaoBranchPattern(br) {
			violations = append(violations, fmt.Sprintf("workflow %s (%s): branch pattern %q escapes yingzao/** isolation", filename, eventName, br))
		}
	}
	return violations
}

func isYingzaoBranchPattern(pattern string) bool {
	if strings.HasPrefix(pattern, "!") {
		return false
	}
	return strings.HasPrefix(pattern, "yingzao/")
}

func parseYAMLFlowSequence(raw string) ([]string, bool) {
	if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return nil, false
	}
	inner := strings.TrimSpace(raw[1 : len(raw)-1])
	if inner == "" {
		return nil, true
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := unquoteYAMLScalar(strings.TrimSpace(p))
		if s != "" {
			out = append(out, s)
		}
	}
	return out, true
}

func unquoteYAMLScalar(s string) string {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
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
				impPath, unquoteErr := strconv.Unquote(imp.Path.Value)
				if unquoteErr != nil {
					violations = append(violations, fmt.Sprintf("%s: invalid import literal %s: %v", filepath.ToSlash(relFile), imp.Path.Value, unquoteErr))
					continue
				}

				// Third-party DB/cloud SDKs are already blocked by the closed go.mod budget;
				// explicitly block stdlib database/sql here.
				if impPath == "database/sql" || strings.HasPrefix(impPath, "database/sql/") {
					violations = append(violations, fmt.Sprintf("%s: forbidden stdlib DB import %q", filepath.ToSlash(relFile), impPath))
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
