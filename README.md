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

## Setup

Edge devices run only `edgewise agent`. It has no AI and needs no AI account, and it only ever makes outgoing
connections, so it works behind NAT. The hub and the AI harness live together somewhere else (a server, a dev
workspace, a VM), and the harness reaches the hub through `edgewise mcp` or `edgewise call`.

**Hub + AI side**

```sh
go install github.com/m3di/edgewise/cmd/edgewise@latest     # or download a release binary
edgewise hub                         # listens on 127.0.0.1:7777; the first start prints the enroll token
claude mcp add edgewise -- edgewise mcp                      # any MCP host works the same way
edgewise call list_devices           # or use one tool from a script, with no MCP host
```

**Device side**

```sh
curl -fLO https://github.com/m3di/edgewise/releases/latest/download/edgewise-darwin-arm64   # see Releases for other platforms
cp examples/macos.json edgewise-agent.json    # pick the actions this device offers, and set "hub"
EDGEWISE_ENROLL_TOKEN=<enroll token> ./edgewise-darwin-arm64 agent
```

### Reaching the hub

- **Directly:** `"hub": "https://hub.example.com"`. Put TLS in front of the hub (`--tls-cert/--tls-key` or a
  reverse proxy). HTTP(S) proxies are used automatically through `HTTPS_PROXY` / `NO_PROXY`.
- **Through a channel the device opens itself** (like ssh's ProxyCommand): set `hub_command`. The agent runs it
  for every connection and speaks HTTP over its stdin/stdout. On the hub side, run `edgewise relay`, which
  pipes to the hub's loopback address. The hub needs no public address at all:

  ```json
  "hub": "http://hub",
  "hub_command": ["ssh", "you@hub-host", "edgewise", "relay"]
  ```

  `kubectl exec -i <pod> -- edgewise relay` works the same way for a hub running in a Kubernetes pod.

Proposals appear in the agent's terminal:

```
──── edgewise proposal prp_6c1f0e2a9b3d4e5f ────
action:   apply_patch  (risk: medium)
          Apply a unified diff to the working tree (git apply). You see the whole patch before approving; nothing is committed.
          patch (5 lines):
  │ --- a/app.js
  │ +++ b/app.js
  │ @@ -1 +1 @@
  │ -console.log("hi")
  │ +console.log("hello")
why:      friendlier greeting
expires:  18:42
Approve? [y/N]
```

If you reject one, the reason you type goes back to the advisor. `examples/code-project.json` lets an advisor
work on a code project: it reads files (git-ignored files and paths outside the project are refused), proposes
patches you see in full, and runs commands from a list you choose.

Actions that need root (`sudo -n ...` in the examples) need a narrow sudoers rule for exactly that command.
Don't run the agent as root. To cross-compile:

```sh
GOOS=linux GOARCH=arm64 go build -o edgewise-pi ./cmd/edgewise          # Pi 3/4/5, 64-bit OS
GOOS=linux GOARCH=arm GOARM=6 go build -o edgewise-pi0 ./cmd/edgewise   # Pi Zero / 32-bit
```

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

- `params` types: `string` (with `enum` or `pattern`, max 256 bytes, no control characters), `text` (multi-line,
  up to 256 KiB, such as a patch; only passed on stdin), `int` (`min`, `max`), `bool`. Set `"optional": true` to
  make a parameter optional.
- `{{name}}` must be a whole argument. Inside `sh -c` scripts, use `"$EDGEWISE_PARAM_NAME"`, quoted.
- `dir` sets the working directory (`~/` is expanded). `stdin` names the parameter fed to stdin.
  `max_output_bytes` (default 8000, max 1 MiB) caps what is sent back.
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

MCP tools: `list_devices`, `get_device`, `propose_action`, `get_proposal`, `list_proposals`. To run one
without an MCP host, use `edgewise call <tool> '<json>'` (pass `-` to read the JSON from stdin).

## Status and roadmap

0.2 is a working prototype for one owner. Planned next:

- [ ] Approval from a phone or another device, for headless Pis and watches
- [ ] Per-device keys (agent signs its reports), key rotation, revoking a device
- [ ] Owner policies: quiet hours, rate limits, auto-approve by risk and time
- [ ] Automatic rollback when telemetry gets worse after a change
- [ ] Multi-tenant hub (owners, fleets, scoped operator tokens) and an audit log
- [ ] Watch agent (companion-app based) and Windows telemetry
- [ ] Rules engine for routine tuning, so the AI is only called for diagnosis

## License

MIT
