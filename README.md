# edgewise

**Edge devices ask, an AI advises, the owner decides.**

edgewise connects a fleet of everyday devices (laptops, Raspberry Pis, servers, eventually watches) to an AI
advisor that looks at how they are doing and proposes improvements. The AI can **only propose**. Each device
decides what it is willing to do, checks every proposal again, and its owner approves or rejects it.

```
 ┌───────────────┐   MCP (stdio)   ┌──────────────┐   HTTPS, device-initiated   ┌───────────────┐
 │  AI harness   │ ──────────────▶ │     hub      │ ◀────────────────────────── │  edge agent   │
 │ (Claude Code, │  list/inspect   │ (middle node)│  report telemetry+manifest  │ laptop, Pi... │
 │  Agent SDK,   │  propose only   │ signs every  │  long-poll for proposals    │ verifies,     │
 │  any MCP host)│                 │  proposal    │  send decision + outcome    │ asks owner,   │
 └───────────────┘                 └──────────────┘                             │ runs own cmds │
                                                                                └───────────────┘
```

## How it stays safe

| Rule | Where it is enforced |
|---|---|
| The device declares a **manifest** of typed actions (`restart_service(service ∈ {nginx, bluetooth})`). Nothing else can be proposed. | hub rejects anything outside it; agent re-checks against its **own** config |
| The **command** behind an action lives only in the device's config. The hub never sees or sends a command. | agent |
| Parameters are typed (enum, pattern, int range, bool) and become whole argv items or `EDGEWISE_PARAM_*` env vars, never pasted into a shell string. | protocol + agent config validation |
| Every proposal is **signed** by the hub (ed25519). The agent pins the hub key when it enrolls (trust on first use). | agent |
| The **owner approves** each proposal at the device. Only `low`-risk actions can be auto-approved, and only if listed locally. With no terminal attached, everything else is rejected. | agent |
| Connections only go from the device to the hub. The hub never connects to a device. | design |
| Device-reported text is untrusted: the terminal display is sanitized, and the AI is told it is data, not instructions. | protocol `Clean`, MCP instructions |
| The MCP bridge has **no execute tool**. `propose_action` is the most it can do. | mcp |

## Quick start (one laptop)

You need Go 1.23 or newer.

```sh
git clone https://github.com/m3di/edgewise && cd edgewise
go build -o edgewise ./cmd/edgewise

# 1. Run the hub. The first start prints the enroll token.
./edgewise hub

# 2. In a second terminal, run the agent. Start from an example and edit the actions.
cp examples/macos.json edgewise-agent.json        # or examples/linux.json
EDGEWISE_ENROLL_TOKEN=<token from step 1> ./edgewise agent

# 3. In a third terminal, start Claude Code in the repo. .mcp.json registers the
#    edgewise MCP server; approve it when asked.
claude
#    > "look at my devices and suggest one improvement"
```

Proposals appear in the agent's terminal:

```
──── edgewise proposal prp_6c1f0e2a9b3d4e5f ────
action:   quit_app  (risk: medium)
          Ask an app from an allowlist to quit normally (it can save its work).
params:   app=Docker
why:      Docker has used ~35% CPU for the last 40 minutes with no containers running,
          and the battery is at 18% and discharging.
expected: load1 drops from ~4 to ~1.5; slower battery drain.
expires:  18:42
Approve? [y/N]
```

If you reject one, the reason you type goes back to the advisor.

For another MCP host, run `edgewise mcp` as a stdio server. It reads the operator token from the hub's data
directory, or from `EDGEWISE_ADMIN_TOKEN`, and the hub URL from `--hub` or `EDGEWISE_HUB`.

## More devices

Run the hub where every device can reach it, behind TLS (`--tls-cert/--tls-key` or a reverse proxy). Then on each
device, run `edgewise agent` with `"hub": "https://..."` and the enroll token. To cross-compile:

```sh
GOOS=linux GOARCH=arm64 go build -o edgewise-pi ./cmd/edgewise          # Pi 3/4/5, 64-bit OS
GOOS=linux GOARCH=arm GOARM=6 go build -o edgewise-pi0 ./cmd/edgewise   # Pi Zero / 32-bit
```

Actions that need root (`sudo -n ...` in the examples) need a narrow sudoers rule for exactly that command.
Don't run the agent as root.

## Writing actions

```json
{
  "name": "restart_service",
  "description": "Restart one systemd service from an allowlist.",
  "risk": "medium",
  "params": { "service": { "type": "string", "enum": ["NetworkManager", "bluetooth"] } },
  "command": ["sudo", "-n", "systemctl", "restart", "{{service}}"],
  "timeout_seconds": 30,
  "rollback": "some_other_action"
}
```

- `params` types: `string` (with `enum` or `pattern`, max 256 bytes, no control characters), `int` (`min`, `max`),
  `bool`. Set `"optional": true` to make a parameter optional.
- `{{name}}` must be a whole argument. Inside `sh -c` scripts, use `"$EDGEWISE_PARAM_NAME"`, quoted.
- Make read-only diagnostics (`risk: low`) auto-approvable, so the advisor can look before it suggests a change.
- `risk` is what the owner sees. Be honest with it.

The built-in `advice` action is always available. It shows a recommendation and changes nothing.

## API

The device API uses `Authorization: Bearer <device_id>.<secret>`:
`POST /v1/agent/enroll`, `POST /v1/agent/report`, `GET /v1/agent/proposals?wait=30`,
`POST /v1/agent/proposals/{id}/decision`, `POST /v1/agent/proposals/{id}/outcome`.

The operator API uses `Authorization: Bearer <admin token>`:
`GET /v1/devices`, `GET /v1/devices/{id}?history=N`, `POST /v1/devices/{id}/proposals`,
`GET /v1/proposals?device_id=&status=&limit=`, `GET /v1/proposals/{id}?wait=N`.

MCP tools: `list_devices`, `get_device`, `propose_action`, `get_proposal`, `list_proposals`.

## Status and roadmap

0.1 is a working prototype for one owner. Planned next:

- [ ] Approval from a phone or another device, for headless Pis and watches
- [ ] Per-device keys (agent signs its reports), key rotation, revoking a device
- [ ] Owner policies: quiet hours, rate limits, auto-approve by risk and time
- [ ] Automatic rollback when telemetry gets worse after a change
- [ ] Multi-tenant hub (owners, fleets, scoped operator tokens) and an audit log
- [ ] Watch agent (companion-app based) and Windows telemetry
- [ ] Rules engine for routine tuning, so the AI is only called for diagnosis

## License

MIT
