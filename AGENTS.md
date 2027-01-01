# Agent Guidelines

Concise working conventions for coding agents operating in `polyglot-server`.

## Workspace Isolation

- Treat this repository as a self-contained workspace. Do not read, search, or access files, configs, logs, or directories outside the repository root without explicit user permission (aside from sibling `polyglot-*` repositories when explicitly coordinating cross-repo work).
- Do not inspect or copy host-specific environment variables, shell profiles, credentials, or personal/local paths into repository artifacts.

## Public Repository Hygiene

- Use synthetic, standards-reserved placeholders for all tests, docs, comments, changelogs, and PR descriptions:
  - Domains: `example.com`, `*.internal.example`, `gateway.example`
  - IPs: RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
  - Identifiers: clearly synthetic values (`acme/demo-app`, `CUSTOM_API_KEY`, `example0001`)
- Never commit real hostnames, IP addresses, cloud account/resource IDs, credentials, tokens, or personal/work contact metadata—even if they appear in local debugging output or pasted logs.

## Architecture & Engineering Charter ([docs/architecture.md](docs/architecture.md))

- **Core vs. Extension boundaries:**
  - `internal/*` is minimal frozen Core and must **never** import `ext/*` or `cmd/*`.
  - `internal/protocol` and `internal/db` stay repo-local leaves (zero imports from other `polyglot-server` packages).
  - `internal/auth` depends only on `internal/db`.
  - `internal/hub` depends only on `internal/auth` and `internal/protocol` (storage-free real-time data plane).
  - Independent vertical capabilities under `ext/<name>/` must **never** import sibling `ext/<other>` packages; cross-capability wiring belongs strictly to plain-Go `Deps` constructor DI in `cmd/polyglot-server/`.
- **Cloud-agnostic & `CGO_ENABLED=0` portability ([ADR 0001](docs/adr/0001-control-plane-and-cloud-execution-decoupling.md)):**
  - Never import cloud vendor SDKs (AWS, GCP, Azure, Aliyun) into `polyglot-server`. Cloud execution runs behind `$WORKER_BRIDGE_URL` and generic HTTP/WebSocket contracts.
  - Keep `CGO_ENABLED=0` cross-compilation green across `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `windows/amd64`.
- **Protocol alignment:** Speak only versioned **Polyglot Node/Hub Protocol v1** schemas from `polyglot-acpd/spec/` (no raw ACP parsing or provider-specific quirks inside the Hub).
- **File size & cohesion guardrail:** Keep every production `.go` file `<= 1,500` LOC (prefer cohesive 200–700 LOC files within the same package before introducing subpackages). When a file grows past ~1,000 LOC, split along domain responsibilities rather than accumulating unrelated handlers in one monolith.
- **Package `README.md` boundaries:** Every top-level package under `internal/*` and `ext/*` maintains a concise `README.md` stating ownership, coupling boundaries, and a brief file index for multi-file packages.
- **Entity provenance & concurrency hygiene:** Document non-obvious wire/domain structs, lock ordering invariants (`mu` / `RLock` assumptions on `*Locked` helpers), and timeout/ring-buffer constants with Go doc comments. Avoid wall-clock `time.Sleep` synchronization in tests—prefer injected clocks (`WithClock`), channels, or deterministic synchronization.

- **Testing policy:** Tests exist only for real defects: incident first, contract second. Only `contract/<number>_test.go` files are allowed under `contract/` (no other tracked files there, and no `*_test.go` elsewhere); existing contracts on `main` are immutable; never add tests for coverage or speculative scenarios.

## Git Workflow & Hooks

- Follow [CONTRIBUTING.md](CONTRIBUTING.md): one branch per feature/fix/refactor, Conventional Commits, squash-merged into `main`.
- Respect all configured Git hooks (`pre-commit`, `pre-push`, including `gitleaks` or secret/hygiene checks). **Never bypass hooks with `--no-verify` or `-n`.**
- Keep `go vet ./...`, `go test -race -count=1 ./...`, and `CGO_ENABLED=0 go build ./cmd/polyglot-server` green before committing or opening a PR.
