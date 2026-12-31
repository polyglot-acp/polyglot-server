# `internal/protocol` (Core)

Pure wire types and envelope encoding for **Polyglot Node/Hub Protocol v1** (`ProtocolVersion = 1`).

## Ownership

- Canonical `Envelope` framing (`v`, `type`, `id`, `nodeId`, `ts`, `payload`) and helper constructors (`NewEnvelope`, `DecodePayload`).
- Typed payloads for node presence (`node.register`, `node.presence`, `node.inventory`, `node.heartbeat`), session lifecycle & sync (`session.create`, `session.subscribe`, `session.snapshot`, `session.delta`, `session.hydrate`, `session.list`), turn control (`prompt.send`, `prompt.cancel`), approval arbitration (`approval.request`, `approval.decide`, `approval.resolved`), and C2C remote RPCs (shell, skills, file preview, MCP, orchestration).
- Aligned with the cross-repository schema Single Source of Truth in `polyglot-acpd/spec/hub-protocol-v1.schema.json`, embedded directly into the runtime strict validator (`schema_validator.go`, `ValidatePayload`) and verified by zero-dependency Go contract tests (`schema_contract_test.go`) against `testdata/hub-protocol-v1.schema.json` and `testdata/hub_protocol_v1_golden.json` with automatic SHA-256 parity checks when `polyglot-acpd` is present locally.

## Coupling

- **Zero internal or extension dependencies** (Go standard library only).
