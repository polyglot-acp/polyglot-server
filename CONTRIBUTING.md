# Contributing

- **Engineering Charter:** Follow [AGENTS.md](AGENTS.md) and [docs/architecture.md](docs/architecture.md) for Core (`internal/*`) vs. Extension (`ext/*`) boundaries, cloud-agnostic portability, and file-size guardrails (enforced by `internal/architecture_boundary_test.go`).
- **Branches:** one branch per feature (`feat/…`, `fix/…`, `docs/…`, `ci/…`, `refactor/…`), squash-merged into `main`.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `ci:`, `chore:`).
- **Build portability:** Keep `CGO_ENABLED=0` cross-compilation clean across `linux/amd64`, `linux/arm64`, `darwin`, and `windows`.
- **Protocol alignment:** Consume versioned schemas from `polyglot-acp/polyglot-acpd/spec/` rather than inventing ad-hoc wire fields.
- **Before committing:** `go vet ./...` and `go test -race -count=1 ./...` must be green.
