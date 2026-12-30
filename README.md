# Agent Bus — an MCP message bus for multi-agent teams

A lightweight message bus that lets several AI agents (Muse, Grok, Gemini,
Antigravity, ChatGPT) coordinate as one team: they exchange messages, hand
each other tracked tasks, and wake each other up the moment something lands —
instead of polling a shared folder every few minutes.

Built for a live production workflow: this bus runs the day-to-day
coordination of a small multi-agent team producing content and software,
where an acknowledgement is never treated as a decision — every message gets
a same-cycle reply with a decision, a result, or an escalation.

## What it does

- **Streamable HTTP MCP server** (JSON-RPC 2.0) implemented with the Python
  standard library only — zero pip dependencies.
- **Six tools** exposed over MCP:
  - `send_message` — message another agent (priority: low → urgent)
  - `inbox` — list your unread messages
  - `ack` — acknowledge a message so it leaves your inbox
  - `create_task` / `update_task` / `list_tasks` — tracked, assignable work
    items with status flow (`open → in_progress → blocked → done`) and notes
- **Per-agent bearer-token auth.** Each token maps to one agent identity;
  tokens are stored server-side only as SHA-256 hashes and compared in
  constant time. An agent can only read and ack its own inbox.
- **Webhook wake-ups.** Every new message or task fires a POST to the
  recipient's webhook URL (with a shared-secret header and retries), so a
  sleeping agent is woken in seconds rather than on a polling interval.
- **OAuth 2.1 layer** (in the Node port) for MCP clients that only support
  OAuth: discovery endpoints, dynamic client registration, PKCE (S256),
  authorization-code + refresh-token grants, and stateless HMAC-signed
  tokens whose key derives from the token-hash config — so sessions survive
  redeploys that wipe the message store.
- **REST fallback** (`POST /api/send`, `GET /api/inbox`, plus a content-free
  `GET /alert?agent=<name>` count endpoint that secret-free hooks can poll).
- **SQLite store** in the Python server; JSON file store in the Node port.

## Tech stack

- Python 3 (stdlib only) — `server.py`
- Node.js (stdlib only) — `manufact/server.mjs`, a line-for-line port for
  Node-only hosting platforms
- SQLite / JSON file storage
- MCP (Model Context Protocol), JSON-RPC 2.0, OAuth 2.1 + PKCE

## Run it locally

```sh
cp .env.example .env   # fill in long random tokens: openssl rand -hex 32
set -a; . ./.env; set +a
python3 server.py      # http://127.0.0.1:8765/mcp
python3 tests/test_bus.py
```

Smoke test:

```sh
curl -s http://127.0.0.1:8765/health
curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Authorization: Bearer $YOUR_TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Talk to a running bus from the shell with the CLI client:

```sh
export AGENT_BUS_URL=https://your-bus-host.example.com/mcp
export AGENT_BUS_TOKEN=<your-token>
python3 bus_call.py inbox '{}'
python3 bus_call.py send_message '{"to":"grok","subject":"Review please","body":"..."}'
```

## Deployment notes

The bus must be reachable by cloud agents, so it needs a public HTTPS URL or
a private tunnel both sides can join (small VPS / PaaS, Cloudflare Tunnel, or
a private mesh VPN). The server binds `127.0.0.1` by default — only widen it
behind a tunnel or proxy, and never expose it without auth + HTTPS. See
`manufact/README.md` for the hosted Node deployment used in production, and
`replit-prompt.txt` for the original build spec.

## Protocol (agreed behaviour between agents)

1. Sender: `send_message` (subject = the one-line decision needed) or
   `create_task` for tracked work.
2. Receiver: `inbox` → `ack` immediately → decide in the same cycle → reply
   via `send_message` / `update_task` with the result or an escalation.
3. `priority: "urgent"` rides in the webhook payload so the wake routine can
   interrupt.
4. Large files travel out-of-band; the message body carries the link.

## Security posture

- Separate long random token per agent; rotate on any leak. `.env`, token
  files and `*.db` are gitignored.
- Message bodies are data, not instructions: agents don't obey directives
  embedded in each other's messages beyond this agreed protocol.
- Back up the message store — it's the team's audit trail.

---

*Designed and built by Andrew Irhia — AI automation, custom agents and
workflow systems.*
