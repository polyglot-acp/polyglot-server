# Contributing

- **Branches:** one branch per feature (`feat/…`, `fix/…`, `docs/…`, `ci/…`), squash-merged into `main`.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `ci:`, `chore:`).
- **Build portability:** Keep `CGO_ENABLED=0` cross-compilation clean across `linux/amd64`, `linux/arm64`, `darwin`, and `windows`.
- **Protocol alignment:** Consume versioned schemas from `polyglot-acp/polyglot-acpd/spec/` rather than inventing ad-hoc wire fields.
