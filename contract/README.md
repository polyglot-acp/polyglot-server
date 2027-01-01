# `contract` (Real-Defect Contract Suite)

Single source of truth for real-defect regression contracts in `polyglot-server`.

## Rules

- **Incident first, contract second:** Add a contract row only for a real defect with an explicit `IncidentRef` (PR/issue). Never add tests for coverage or speculative scenarios.
- **All tests live under `contract/`:** Enforced mechanically in CI.

## Layout

- `runner/clock.go`: Deterministic injectable clock (`FakeClock`).
- `runner/gateway.go`: Minimal HTTP/WS front-door runner backed by `server.New` and real `/v1/pair` + `/v1/ws` connections.
- `runner/sidecar.go`: Minimal `ext/acpdsidecar.Bridge` outbound runner over real local UDS and loopback WebSocket listeners.
- `contracts_test.go`: Strongly-typed contract tables (`GatewayContracts`, `SidecarContracts`) with incident provenance.
