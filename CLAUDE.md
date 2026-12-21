# edgewise

Go, no third-party dependencies. A single binary: `edgewise hub|agent|mcp|telemetry`.

- `internal/protocol`: wire types, manifest and parameter validation, proposal signing, `Clean`.
- `internal/hub`: the middle node's HTTP API and JSON-file state.
- `internal/mcp`: stdio MCP server over the hub's operator API.
- `internal/agent`: the edge agent: config, telemetry, approval, execution.

## The invariant (do not break it)

The AI side can only **propose** typed actions from a device's own manifest. Never add:
- an MCP tool or hub endpoint that executes something, or that sends a command, script or file path to run;
- a generic "run shell" action, or a way for the hub to change a device's manifest or commands;
- a connection from the hub to a device (devices always connect out, directly or through their own `hub_command`);
- anything on the device side that needs an AI provider or account (devices run only the agent);
- auto-approval of anything above `low` risk, or approval by anyone except the device's owner.

The agent re-validates every proposal against its own config and verifies the hub's signature. Keep both checks.
Treat everything a device reports as untrusted: sanitize with `protocol.Clean` before showing it or storing it.

If something useful needs more power, add a typed action to the device's config, not a backdoor in the protocol.

## Working

- `gofmt -l .`, `go vet ./...`, `go test ./internal/<pkg>/`; CI also builds for linux arm/arm64/amd64, darwin and windows.
- Telemetry is best effort per OS (`collectLinux`, `collectDarwin`); never fail a report because one field is missing.
- To try it end to end, see the README quick start. In this repo, `.mcp.json` lets Claude Code use the local hub.
