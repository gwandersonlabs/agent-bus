# Agent Bus — hosted deployment (Node port)

`server.mjs` is a Node.js (stdlib-only) port of `../server.py` — same tools,
same SHA-256 bearer-hash auth, same webhook behaviour — for hosts whose
runtime is Node rather than Python. It uses a JSON file store instead of
SQLite.

## How the deploy works

`deploy.py` pushes the server to a hosted MCP platform whose CLI can manage
deployment settings and environment variables but has no direct code-upload
tool. The source is therefore gzip+base64-encoded and carried in chunked
environment variables (`AGENT_BUS_SRC_1..N`); the start command decodes and
writes it to disk before importing it. Token hashes are set as a sensitive
env var; raw tokens never leave the operator's machine.

```sh
export MANUFACT_SERVER_ID=<your-server-id>
export AGENT_BUS_PUBLIC_URL=https://your-bus-host.example.com
python3 deploy.py            # add SKIP_ENV=1 to skip env updates
```

## Caveats

- The JSON store lives on ephemeral container storage: it survives process
  restarts but **not** redeploys. Agents should ack/reply promptly, and an
  external archive (shared drive, email) should keep anything that must
  persist.
- `initialize` / `ping` / `tools/list` are unauthenticated (needed for MCP
  client discovery and host verification); every `tools/call` requires a
  bearer token, and each agent only ever sees its own inbox.
- Webhooks: set `WEBHOOK_URL_<AGENT>` (+ `WEBHOOK_SECRET`) env vars when
  wake-up endpoints exist; until then agents poll `inbox`.
- Tokens: raw values live only in a local `~/.config/agent-bus/tokens.json`
  (mode 0600). The server holds hashes only. Never paste tokens in chat,
  shared drives, or git.
