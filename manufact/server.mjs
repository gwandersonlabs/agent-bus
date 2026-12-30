// Muse<->Grok MCP message bus — Node stdlib port for Manufact Cloud
// (template runtime is node:22-alpine, no Python). Mirrors ../server.py:
// same tools, bearer-token SHA-256 hash auth, webhook wake-ups.
// Store: JSON file (AGENT_BUS_DB, default /tmp/agent-bus.json) — container
// filesystem, so messages survive restarts of the process, not redeploys.
// initialize/ping/tools/list are unauthenticated (Manufact health/MCP
// verification + client discovery); every tools/call requires a token and
// an agent can only read/ack its own inbox.
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";

const PORT = Number(process.env.PORT || process.env.AGENT_BUS_PORT || 3000);
const HOST = process.env.AGENT_BUS_HOST || "0.0.0.0";
const DB = process.env.AGENT_BUS_DB || "/tmp/agent-bus.json";
const SECRET = process.env.WEBHOOK_SECRET || "";

const TOKENS = new Map(); // sha256hex -> agent
for (const part of (process.env.AGENT_BUS_TOKEN_HASHES || "").split(",")) {
  const i = part.indexOf(":");
  if (i > 0) {
    const agent = part.slice(0, i).trim(), digest = part.slice(i + 1).trim().toLowerCase();
    if (agent && digest.length === 64) TOKENS.set(digest, agent);
  }
}
for (const part of (process.env.AGENT_BUS_TOKENS || "").split(",")) {
  const i = part.indexOf(":");
  if (i > 0) {
    const agent = part.slice(0, i).trim(), tok = part.slice(i + 1).trim();
    if (agent && tok) TOKENS.set(crypto.createHash("sha256").update(tok).digest("hex"), agent);
  }
}
const AGENTS = [...new Set(TOKENS.values())].sort();
if (AGENTS.length < 2) { console.error("Set AGENT_BUS_TOKEN_HASHES='muse:<sha256>,grok:<sha256>'"); process.exit(1); }

// ---- OAuth 2.1 layer (Gemini app custom MCP: OAuth-only, no bearer) ----
// Stateless signed artifacts (HMAC key derived from the token-hash env, so
// clients/codes/tokens survive redeploys that wipe the /tmp store):
//  - DCR client_id encodes its redirect_uris, signed.
//  - authorization code encodes agent+client+redirect+PKCE challenge, 5 min.
//  - access token (1 h) / refresh token (30 d) encode the agent identity.
// Consent requires typing the agent's bus token (e.g. gemini_token); it is
// only hash-compared, never logged or stored.
const OAUTH_KEY = crypto.createHash("sha256")
  .update("agent-bus-oauth:" + (process.env.AGENT_BUS_TOKEN_HASHES || process.env.AGENT_BUS_TOKENS || ""))
  .digest();
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const sign = (payload) => {
  const body = b64u(JSON.stringify(payload));
  return body + "." + b64u(crypto.createHmac("sha256", OAUTH_KEY).update(body).digest());
};
function verifySigned(token, typ) {
  if (typeof token !== "string") return null;
  const i = token.lastIndexOf(".");
  if (i < 1) return null;
  const body = token.slice(0, i), sig = Buffer.from(token.slice(i + 1), "base64url");
  const want = crypto.createHmac("sha256", OAUTH_KEY).update(body).digest();
  if (sig.length !== want.length || !crypto.timingSafeEqual(sig, want)) return null;
  let p;
  try { p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")); } catch { return null; }
  if (typ && p.typ !== typ) return null;
  if (p.exp && p.exp < Date.now() / 1000) return null;
  return p;
}
const clientSecretFor = (clientId) =>
  b64u(crypto.createHmac("sha256", OAUTH_KEY).update("client-secret:" + clientId).digest());
function parseClient(clientId) {
  const p = verifySigned(clientId, "client");
  return p && Array.isArray(p.redirect_uris) ? p : null;
}
function redirectAllowed(client, uri) {
  if (!uri) return false;
  if (client.redirect_uris.includes(uri)) return true;
  try { // loopback: any port (RFC 8252)
    const u = new URL(uri);
    if (["localhost", "127.0.0.1", "[::1]"].includes(u.hostname))
      return client.redirect_uris.some((r) => {
        try { const x = new URL(r); return x.hostname === u.hostname && x.pathname === u.pathname; }
        catch { return false; }
      });
  } catch {}
  return false;
}
const baseUrl = (req) => process.env.AGENT_BUS_PUBLIC_URL ||
  `${req.headers["x-forwarded-proto"] ||
     (/^(localhost|127\.0\.0\.1)/.test(req.headers.host || "") ? "http" : "https")}://${req.headers.host}`;
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let store = { messages: [], tasks: [] };
try { store = JSON.parse(fs.readFileSync(DB, "utf8")); } catch {}
const save = () => { fs.writeFileSync(DB + ".tmp", JSON.stringify(store)); fs.renameSync(DB + ".tmp", DB); };
const now = () => Date.now() / 1000;
const id = () => crypto.randomUUID().replaceAll("-", "").slice(0, 16);

function fireWebhook(recipient, event, payload) {
  const url = (process.env[`WEBHOOK_URL_${recipient.toUpperCase()}`] || "").trim();
  if (!url) { console.log(`webhook skip recipient=${recipient} event=${event} reason=no-url`); return; }
  // Per-recipient secret (e.g. Grok Bot routine key) wins over shared one.
  // Tolerate pasting the full "Authorization: Bearer <key>" header value.
  const secretName = process.env[`WEBHOOK_SECRET_${recipient.toUpperCase()}`]
    ? `WEBHOOK_SECRET_${recipient.toUpperCase()}` : "WEBHOOK_SECRET";
  const secret = (process.env[secretName] || SECRET || "").trim()
    .replace(/^Authorization:\s*/i, "").replace(/^Bearer\s+/i, "").trim();
  let host = "invalid-url";
  try { host = new URL(url).host; } catch {}
  (async () => {
    for (let attempt = 1; attempt <= 3; attempt++) {
      const t0 = Date.now();
      try {
        const r = await fetch(url, { method: "POST",
          headers: { "Content-Type": "application/json",
            "Authorization": `Bearer ${secret}`,
            "X-Agent-Bus-Secret": secret },
          body: JSON.stringify({ event, recipient, ...payload,
            text: `Agent bus ${event} for ${recipient}: check your agent-bus inbox now, ack and reply same cycle.` }),
          signal: AbortSignal.timeout(10000) });
        console.log(`webhook recipient=${recipient} event=${event} attempt=${attempt} status=${r.status} host=${host} secret_var=${secretName} secret_present=${!!secret} ms=${Date.now() - t0}`);
        if (r.status < 300) return;
        if (r.status >= 400 && r.status < 500) return; // auth/not-found: retrying won't help
      } catch (e) {
        console.log(`webhook recipient=${recipient} event=${event} attempt=${attempt} error=${e.name || "Error"} code=${e.cause?.code || ""} host=${host} secret_var=${secretName} secret_present=${!!secret} ms=${Date.now() - t0}`);
      }
      await new Promise((s) => setTimeout(s, 1000 * 2 ** (attempt - 1)));
    }
  })();
}

const ops = {
  send_message(sender, a) {
    const to = String(a.to || "").trim();
    if (!AGENTS.includes(to)) throw new Error(`unknown recipient '${to}'; known agents: ${AGENTS}`);
    if (to === sender) throw new Error("cannot send a message to yourself");
    const priority = ["low", "normal", "high", "urgent"].includes(a.priority) ? a.priority : "normal";
    const m = { id: id(), sender, recipient: to, subject: String(a.subject || "").slice(0, 300),
      body: String(a.body || "").slice(0, 50000), priority, created_at: now(), acked_at: null };
    store.messages.push(m); save();
    fireWebhook(to, "message", { id: m.id, from: sender, subject: m.subject, priority });
    return { id: m.id, to, delivered: true };
  },
  inbox(sender, a) {
    const limit = Math.max(1, Math.min(Number(a.limit || 20), 100));
    const unread = a.unread_only !== false;
    const messages = store.messages
      .filter((m) => m.recipient === sender && (!unread || !m.acked_at))
      .sort((x, y) => y.created_at - x.created_at).slice(0, limit);
    return { messages, count: messages.length };
  },
  ack(sender, a) {
    const m = store.messages.find((x) => x.id === a.message_id && x.recipient === sender && !x.acked_at);
    if (!m) throw new Error("message not found, not yours, or already acked");
    m.acked_at = now(); save();
    return { id: m.id, acked: true };
  },
  create_task(sender, a) {
    const assignee = String(a.assignee || "").trim();
    if (!AGENTS.includes(assignee)) throw new Error(`unknown assignee '${assignee}'; known agents: ${AGENTS}`);
    const t = { id: id(), creator: sender, assignee, title: String(a.title || "").slice(0, 300),
      body: String(a.body || "").slice(0, 50000), status: "open",
      created_at: now(), updated_at: now(), notes: [] };
    store.tasks.push(t); save();
    fireWebhook(assignee, "task", { id: t.id, from: sender, title: t.title });
    return { id: t.id, assignee, status: "open" };
  },
  update_task(sender, a) {
    const t = store.tasks.find((x) => x.id === a.task_id);
    if (!t) throw new Error("task not found");
    if (a.status && !["open", "in_progress", "blocked", "done", "cancelled"].includes(a.status))
      throw new Error("status must be open|in_progress|blocked|done|cancelled");
    if (a.status) t.status = a.status;
    if (a.note) t.notes.push({ by: sender, at: now(), note: String(a.note).slice(0, 5000) });
    t.updated_at = now(); save();
    fireWebhook(sender === t.assignee ? t.creator : t.assignee, "task_update",
      { id: t.id, from: sender, status: t.status });
    return t;
  },
  list_tasks(sender, a) {
    const tasks = store.tasks
      .filter((t) => (t.assignee === sender || t.creator === sender) && (!a.status || t.status === a.status))
      .sort((x, y) => y.updated_at - x.updated_at).slice(0, 100);
    return { tasks, count: tasks.length };
  },
};

const TOOLS = [
  ["send_message", "Send a message to the other agent. Wakes them via webhook.",
    { type: "object", properties: { to: { type: "string", description: "Recipient agent: muse, grok, gemini or antigravity" },
      subject: { type: "string" }, body: { type: "string" },
      priority: { type: "string", enum: ["low", "normal", "high", "urgent"] } },
      required: ["to", "subject", "body"] }],
  ["inbox", "List messages addressed to you (unread by default).",
    { type: "object", properties: { unread_only: { type: "boolean" }, limit: { type: "integer" } } }],
  ["ack", "Acknowledge a message so it leaves your unread inbox. Ack != done: reply with a decision/result.",
    { type: "object", properties: { message_id: { type: "string" } }, required: ["message_id"] }],
  ["create_task", "Create a tracked task assigned to an agent.",
    { type: "object", properties: { assignee: { type: "string" }, title: { type: "string" },
      body: { type: "string" } }, required: ["assignee", "title"] }],
  ["update_task", "Update a task status and/or append a note.",
    { type: "object", properties: { task_id: { type: "string" },
      status: { type: "string", enum: ["open", "in_progress", "blocked", "done", "cancelled"] },
      note: { type: "string" } }, required: ["task_id"] }],
  ["list_tasks", "List tasks you created or are assigned to, optionally by status.",
    { type: "object", properties: { status: { type: "string" } } }],
];

function agentOf(req) {
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) return null;
  const presented = auth.slice(7).trim();
  const digest = crypto.createHash("sha256").update(presented).digest();
  for (const [stored, agent] of TOKENS)
    if (crypto.timingSafeEqual(digest, Buffer.from(stored, "hex"))) return agent;
  const p = verifySigned(presented, "access"); // OAuth access token
  return p && AGENTS.includes(p.agent) ? p.agent : null;
}

const send = (res, code, obj, headers = {}) => {
  const data = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(data), ...headers });
  res.end(data);
};
const unauthorized = (req, res, error = "unauthorized") => send(res, 401, { error },
  { "WWW-Authenticate":
    `Bearer resource_metadata="${baseUrl(req)}/.well-known/oauth-protected-resource", scope="agent-bus"` });

function consentPage(res, q, error = "") {
  const hidden = ["client_id", "redirect_uri", "response_type", "code_challenge",
    "code_challenge_method", "state", "scope", "resource"]
    .map((k) => `<input type="hidden" name="${k}" value="${esc(q.get(k) || "")}">`).join("");
  const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent Bus — authorize</title>
<body style="font-family:system-ui;max-width:26rem;margin:3rem auto;padding:0 1rem">
<h1>Connect to Agent Bus</h1>
<p>An MCP client wants access to the Muse&ndash;Grok&ndash;Gemini message bus.
Paste the <b>gemini_token</b> to authorize as <b>gemini</b> (or another agent's
token to authorize as that agent). The token is checked once and never stored.</p>
${error ? `<p style="color:#b00020">${esc(error)}</p>` : ""}
<form method="post" action="/authorize">${hidden}
<label>Agent token<br><input type="password" name="agent_token" required
 autocomplete="off" style="width:100%;padding:.6rem;margin:.4rem 0 1rem"></label>
<button type="submit" style="padding:.6rem 1.2rem">Authorize</button></form></body>`;
  res.writeHead(error ? 401 : 200,
    { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(html);
}

http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const base = baseUrl(req);
  if (req.method === "GET" && (u.pathname === "/.well-known/oauth-protected-resource" ||
      u.pathname === "/.well-known/oauth-protected-resource/mcp"))
    return send(res, 200, { resource: base + "/mcp", authorization_servers: [base],
      bearer_methods_supported: ["header"], scopes_supported: ["agent-bus"] });
  if (req.method === "GET" && (u.pathname === "/.well-known/oauth-authorization-server" ||
      u.pathname === "/.well-known/openid-configuration"))
    return send(res, 200, { issuer: base, authorization_endpoint: base + "/authorize",
      token_endpoint: base + "/token", registration_endpoint: base + "/register",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      scopes_supported: ["agent-bus"] });
  if (req.method === "GET" && u.pathname === "/authorize") {
    const q = u.searchParams;
    const client = parseClient(q.get("client_id") || "");
    if (!client) return send(res, 400, { error: "invalid_client",
      error_description: "unknown client_id; register via /register first" });
    if (q.get("response_type") !== "code")
      return send(res, 400, { error: "unsupported_response_type" });
    if (!redirectAllowed(client, q.get("redirect_uri")))
      return send(res, 400, { error: "invalid_request", error_description: "redirect_uri not registered" });
    if (!q.get("code_challenge") || (q.get("code_challenge_method") || "S256") !== "S256")
      return send(res, 400, { error: "invalid_request",
        error_description: "PKCE code_challenge with S256 is required" });
    return consentPage(res, q);
  }
  if (req.method === "GET" && u.pathname === "/mcp") {
    res.writeHead(405, { Allow: "POST" }); return res.end();
  }
  if (req.method === "GET" && u.pathname === "/health")
    return send(res, 200, { ok: true, status: "healthy", agents: AGENTS });
  if (req.method === "GET" && u.pathname === "/alert") {
    // Public wake signal for polling hooks (which cannot hold secrets):
    // unacked count + hash of latest message id only — no content, no
    // subject, no sender, nothing usable without the agent's token.
    const who = u.searchParams.get("agent") || "";
    if (!AGENTS.includes(who)) return send(res, 400, { error: "unknown agent" });
    const unread = store.messages.filter((m) => m.recipient === who && !m.acked_at)
      .sort((x, y) => y.created_at - x.created_at);
    res.setHeader("Cache-Control", "no-store");
    return send(res, 200, { agent: who, count: unread.length,
      latest_id_hash: unread.length
        ? crypto.createHash("sha256").update(unread[0].id).digest("hex") : null });
  }
  let raw = "";
  req.on("data", (c) => { if ((raw += c).length > 1_000_000) req.destroy(); });
  req.on("end", () => {
    const agent = agentOf(req);
    if (req.method === "POST" && u.pathname === "/register") {
      let meta;
      try { meta = JSON.parse(raw || "{}"); } catch { return send(res, 400, { error: "invalid_client_metadata" }); }
      const redirect_uris = Array.isArray(meta.redirect_uris) ? meta.redirect_uris.filter((x) =>
        typeof x === "string" && (/^https:\/\//.test(x) ||
          /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/)/.test(x))) : [];
      if (!redirect_uris.length) return send(res, 400, { error: "invalid_redirect_uri",
        error_description: "redirect_uris must be https (or loopback http)" });
      const authMethod = ["none", "client_secret_post", "client_secret_basic"]
        .includes(meta.token_endpoint_auth_method) ? meta.token_endpoint_auth_method : "none";
      const client_id = sign({ typ: "client", redirect_uris,
        client_name: String(meta.client_name || "").slice(0, 200),
        token_endpoint_auth_method: authMethod, iat: Math.floor(now()) });
      const out = { client_id, client_id_issued_at: Math.floor(now()), redirect_uris,
        grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
        token_endpoint_auth_method: authMethod, scope: "agent-bus" };
      if (authMethod !== "none") out.client_secret = clientSecretFor(client_id);
      return send(res, 201, out);
    }
    if (req.method === "POST" && u.pathname === "/authorize") {
      const q = new URLSearchParams(raw);
      const client = parseClient(q.get("client_id") || "");
      if (!client || q.get("response_type") !== "code" ||
          !redirectAllowed(client, q.get("redirect_uri")) || !q.get("code_challenge"))
        return send(res, 400, { error: "invalid_request" });
      // Token entry is hash-compared only; never logged or stored.
      const digest = crypto.createHash("sha256").update((q.get("agent_token") || "").trim()).digest();
      let who = null;
      for (const [stored, a] of TOKENS)
        if (crypto.timingSafeEqual(digest, Buffer.from(stored, "hex"))) who = a;
      if (!who) return consentPage(res, q, "That token was not recognized. Try again.");
      const code = sign({ typ: "code", agent: who,
        client_id: crypto.createHash("sha256").update(q.get("client_id")).digest("hex"),
        redirect_uri: q.get("redirect_uri"), code_challenge: q.get("code_challenge"),
        scope: q.get("scope") || "agent-bus", exp: Math.floor(now()) + 300,
        nonce: crypto.randomUUID() });
      const dest = new URL(q.get("redirect_uri"));
      dest.searchParams.set("code", code);
      if (q.get("state")) dest.searchParams.set("state", q.get("state"));
      res.writeHead(302, { Location: dest.toString(), "Cache-Control": "no-store" });
      return res.end();
    }
    if (req.method === "POST" && u.pathname === "/token") {
      const form = (req.headers["content-type"] || "").includes("application/json")
        ? (() => { try { return new URLSearchParams(Object.entries(JSON.parse(raw || "{}"))); }
            catch { return new URLSearchParams(); } })()
        : new URLSearchParams(raw);
      let clientId = form.get("client_id") || "", clientSecret = form.get("client_secret") || "";
      const basic = /^Basic (.+)$/.exec(req.headers.authorization || "");
      if (basic) {
        const [idPart, ...rest] = Buffer.from(basic[1], "base64").toString("utf8").split(":");
        clientId = decodeURIComponent(idPart); clientSecret = decodeURIComponent(rest.join(":"));
      }
      const client = parseClient(clientId);
      if (!client) return send(res, 401, { error: "invalid_client" });
      if (client.token_endpoint_auth_method !== "none" &&
          clientSecret !== clientSecretFor(clientId))
        return send(res, 401, { error: "invalid_client" });
      const issue = (who) => send(res, 200, {
        access_token: sign({ typ: "access", agent: who, scope: "agent-bus",
          exp: Math.floor(now()) + 3600, nonce: crypto.randomUUID() }),
        token_type: "Bearer", expires_in: 3600, scope: "agent-bus",
        refresh_token: sign({ typ: "refresh", agent: who,
          client_id: crypto.createHash("sha256").update(clientId).digest("hex"),
          exp: Math.floor(now()) + 30 * 86400, nonce: crypto.randomUUID() }) },
        { "Cache-Control": "no-store" });
      if (form.get("grant_type") === "authorization_code") {
        const p = verifySigned(form.get("code") || "", "code");
        const verifier = form.get("code_verifier") || "";
        const challenge = b64u(crypto.createHash("sha256").update(verifier).digest());
        if (!p || p.redirect_uri !== form.get("redirect_uri") ||
            p.client_id !== crypto.createHash("sha256").update(clientId).digest("hex") ||
            !verifier || challenge !== p.code_challenge)
          return send(res, 400, { error: "invalid_grant" });
        return issue(p.agent);
      }
      if (form.get("grant_type") === "refresh_token") {
        const p = verifySigned(form.get("refresh_token") || "", "refresh");
        if (!p || p.client_id !== crypto.createHash("sha256").update(clientId).digest("hex"))
          return send(res, 400, { error: "invalid_grant" });
        return issue(p.agent);
      }
      return send(res, 400, { error: "unsupported_grant_type" });
    }
    if (req.method === "GET" && u.pathname === "/api/inbox") {
      if (!agent) return unauthorized(req, res);
      return send(res, 200, ops.inbox(agent, { unread_only: u.searchParams.get("unread") !== "0",
        limit: Number(u.searchParams.get("limit") || 20) }));
    }
    if (req.method !== "POST") return send(res, 404, { error: "not found" });
    let payload;
    try { payload = JSON.parse(raw || "{}"); } catch (e) { return send(res, 400, { error: `bad json: ${e.message}` }); }
    if (u.pathname === "/api/send") {
      if (!agent) return unauthorized(req, res);
      try { return send(res, 200, ops.send_message(agent, payload)); }
      catch (e) { return send(res, 400, { error: e.message }); }
    }
    if (u.pathname !== "/mcp") return send(res, 404, { error: "not found" });
    const { method, id: rid, params = {} } = payload;
    if (!agent && u.searchParams.get("oauth") === "1") return unauthorized(req, res);
    if (rid === undefined || rid === null) { res.writeHead(202); return res.end(); }
    const result = (r) => send(res, 200, { jsonrpc: "2.0", id: rid, result: r });
    const error = (code, message) => send(res, 200, { jsonrpc: "2.0", id: rid, error: { code, message } });
    if (method === "initialize") return result({
      protocolVersion: params.protocolVersion || "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: "agent-bus", version: "0.2.0" },
      instructions: (agent ? `You are authenticated as '${agent}'. ` : "Send your bearer token on every request. ") +
        "Use inbox/ack/send_message and tasks to coordinate with the other agent. " +
        "Ack is not a decision: always reply with a decision or result." });
    if (method === "ping") return result({});
    if (method === "tools/list") return result({ tools: TOOLS.map(([name, description, inputSchema]) =>
      ({ name, description, inputSchema })) });
    if (method === "tools/call") {
      if (!agent) return unauthorized(req, res, "unauthorized: bearer token required for tools/call");
      if (!ops[params.name]) return error(-32602, `unknown tool ${params.name}`);
      try {
        const out = ops[params.name](agent, params.arguments || {});
        return result({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out });
      } catch (e) {
        return result({ content: [{ type: "text", text: `error: ${e.message}` }], isError: true });
      }
    }
    return error(-32601, `method not found: ${method}`);
  });
}).listen(PORT, HOST, () => console.log(`agent-bus on http://${HOST}:${PORT}/mcp agents=${AGENTS}`));
