#!/usr/bin/env python3
"""Muse<->Grok MCP message bus prototype.

Streamable HTTP MCP (JSON-RPC 2.0) implemented with the Python standard
library only -- no pip dependencies. Bearer-token auth maps each token to an
agent identity ("muse" / "grok"), SQLite store, optional webhook POST on
every new message/task so the receiving agent can be woken immediately
instead of polling Drive.

Endpoints:
  POST /mcp       MCP JSON-RPC (initialize, ping, tools/list, tools/call)
  GET  /health    liveness (no auth, no data)
  POST /api/send  REST fallback (same auth): {"to","subject","body"}
  GET  /api/inbox REST fallback: ?unread=1&limit=20

Config via environment:
  AGENT_BUS_TOKENS   "muse:<token>,grok:<token>"   (required)
  AGENT_BUS_DB       SQLite path (default ./agent_bus.db)
  AGENT_BUS_HOST     bind host (default 127.0.0.1 -- keep private!)
  AGENT_BUS_PORT     bind port (default 8765)
  WEBHOOK_URL_MUSE   POSTed when a message/task arrives for muse
  WEBHOOK_URL_GROK   POSTed when a message/task arrives for grok
  WEBHOOK_SECRET     sent as X-Agent-Bus-Secret header on webhooks
"""
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DB_PATH = os.environ.get("AGENT_BUS_DB", os.path.join(os.path.dirname(__file__), "agent_bus.db"))
HOST = os.environ.get("AGENT_BUS_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGENT_BUS_PORT") or os.environ.get("PORT", "8765"))
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")

_lock = threading.Lock()


def load_tokens():
    tokens = {}
    # Preferred in production: only SHA-256 hashes on the server,
    # AGENT_BUS_TOKEN_HASHES="muse:<sha256hex>,grok:<sha256hex>"
    for part in os.environ.get("AGENT_BUS_TOKEN_HASHES", "").split(","):
        part = part.strip()
        if ":" in part:
            agent, digest = part.split(":", 1)
            if agent.strip() and len(digest.strip()) == 64:
                tokens[digest.strip().lower()] = agent.strip()
    raw = os.environ.get("AGENT_BUS_TOKENS", "")
    for part in raw.split(","):
        part = part.strip()
        if ":" in part:
            agent, tok = part.split(":", 1)
            if agent.strip() and tok.strip():
                # store hash only, compare in constant time
                tokens[hashlib.sha256(tok.strip().encode()).hexdigest()] = agent.strip()
    return tokens


TOKENS = load_tokens()
AGENTS = sorted(set(TOKENS.values()))


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _lock, db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS messages(
              id TEXT PRIMARY KEY, sender TEXT, recipient TEXT, subject TEXT,
              body TEXT, priority TEXT DEFAULT 'normal',
              created_at REAL, acked_at REAL);
            CREATE TABLE IF NOT EXISTS tasks(
              id TEXT PRIMARY KEY, creator TEXT, assignee TEXT, title TEXT,
              body TEXT, status TEXT DEFAULT 'open',
              created_at REAL, updated_at REAL, notes TEXT DEFAULT '[]');
            """
        )


def now():
    return time.time()


def fire_webhook(recipient, event, payload):
    url = os.environ.get(f"WEBHOOK_URL_{recipient.upper()}", "")
    if not url:
        return
    # Per-recipient secret (e.g. Grok Bot routine key) wins over shared one.
    secret = os.environ.get(f"WEBHOOK_SECRET_{recipient.upper()}", "") or WEBHOOK_SECRET

    def _send():
        data = json.dumps({"event": event, "recipient": recipient, **payload}).encode()
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    url, data=data, method="POST",
                    headers={"Content-Type": "application/json",
                             "Authorization": f"Bearer {secret}",
                             "X-Agent-Bus-Secret": secret})
                with urllib.request.urlopen(req, timeout=10) as r:
                    if r.status < 300:
                        return
            except Exception:
                pass
            time.sleep(2 ** attempt)

    threading.Thread(target=_send, daemon=True).start()


# ---------- core operations (sender = authenticated agent) ----------

def op_send_message(sender, a):
    to = str(a.get("to", "")).strip()
    if to not in AGENTS:
        raise ValueError(f"unknown recipient '{to}'; known agents: {AGENTS}")
    if to == sender:
        raise ValueError("cannot send a message to yourself")
    mid = uuid.uuid4().hex[:16]
    subject = str(a.get("subject", ""))[:300]
    body = str(a.get("body", ""))[:50000]
    priority = a.get("priority", "normal")
    if priority not in ("low", "normal", "high", "urgent"):
        priority = "normal"
    with _lock, db() as c:
        c.execute("INSERT INTO messages VALUES (?,?,?,?,?,?,?,NULL)",
                  (mid, sender, to, subject, body, priority, now()))
    fire_webhook(to, "message", {"id": mid, "from": sender, "subject": subject, "priority": priority})
    return {"id": mid, "to": to, "delivered": True}


def op_inbox(sender, a):
    limit = max(1, min(int(a.get("limit", 20)), 100))
    unread = bool(a.get("unread_only", True))
    q = "SELECT * FROM messages WHERE recipient=?"
    if unread:
        q += " AND acked_at IS NULL"
    q += " ORDER BY created_at DESC LIMIT ?"
    with db() as c:
        rows = c.execute(q, (sender, limit)).fetchall()
    return {"messages": [dict(r) for r in rows], "count": len(rows)}


def op_ack(sender, a):
    mid = str(a.get("message_id", ""))
    with _lock, db() as c:
        cur = c.execute(
            "UPDATE messages SET acked_at=? WHERE id=? AND recipient=? AND acked_at IS NULL",
            (now(), mid, sender))
        changed = cur.rowcount
    if not changed:
        raise ValueError("message not found, not yours, or already acked")
    return {"id": mid, "acked": True}


def op_create_task(sender, a):
    assignee = str(a.get("assignee", "")).strip()
    if assignee not in AGENTS:
        raise ValueError(f"unknown assignee '{assignee}'; known agents: {AGENTS}")
    tid = uuid.uuid4().hex[:16]
    title = str(a.get("title", ""))[:300]
    body = str(a.get("body", ""))[:50000]
    with _lock, db() as c:
        c.execute("INSERT INTO tasks VALUES (?,?,?,?,?,'open',?,?,'[]')",
                  (tid, sender, assignee, title, body, now(), now()))
    fire_webhook(assignee, "task", {"id": tid, "from": sender, "title": title})
    return {"id": tid, "assignee": assignee, "status": "open"}


def op_update_task(sender, a):
    tid = str(a.get("task_id", ""))
    status = a.get("status")
    if status not in (None, "open", "in_progress", "blocked", "done", "cancelled"):
        raise ValueError("status must be open|in_progress|blocked|done|cancelled")
    with _lock, db() as c:
        row = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        if not row:
            raise ValueError("task not found")
        notes = json.loads(row["notes"])
        if a.get("note"):
            notes.append({"by": sender, "at": now(), "note": str(a["note"])[:5000]})
        c.execute("UPDATE tasks SET status=?, notes=?, updated_at=? WHERE id=?",
                  (status or row["status"], json.dumps(notes), now(), tid))
        row = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
    other = row["creator"] if sender == row["assignee"] else row["assignee"]
    fire_webhook(other, "task_update", {"id": tid, "from": sender, "status": row["status"]})
    d = dict(row); d["notes"] = json.loads(d["notes"])
    return d


def op_list_tasks(sender, a):
    status = a.get("status")
    q = "SELECT * FROM tasks WHERE (assignee=? OR creator=?)"
    params = [sender, sender]
    if status:
        q += " AND status=?"; params.append(status)
    q += " ORDER BY updated_at DESC LIMIT 100"
    with db() as c:
        rows = c.execute(q, params).fetchall()
    out = []
    for r in rows:
        d = dict(r); d["notes"] = json.loads(d["notes"]); out.append(d)
    return {"tasks": out, "count": len(out)}


TOOLS = {
    "send_message": (op_send_message, "Send a message to the other agent. Wakes them via webhook.",
        {"type": "object", "properties": {
            "to": {"type": "string", "description": "Recipient agent: muse or grok"},
            "subject": {"type": "string"}, "body": {"type": "string"},
            "priority": {"type": "string", "enum": ["low", "normal", "high", "urgent"]}},
         "required": ["to", "subject", "body"]}),
    "inbox": (op_inbox, "List messages addressed to you (unread by default).",
        {"type": "object", "properties": {
            "unread_only": {"type": "boolean"}, "limit": {"type": "integer"}}}),
    "ack": (op_ack, "Acknowledge a message so it leaves your unread inbox. Ack != done: reply with a decision/result.",
        {"type": "object", "properties": {"message_id": {"type": "string"}}, "required": ["message_id"]}),
    "create_task": (op_create_task, "Create a tracked task assigned to an agent.",
        {"type": "object", "properties": {
            "assignee": {"type": "string"}, "title": {"type": "string"}, "body": {"type": "string"}},
         "required": ["assignee", "title"]}),
    "update_task": (op_update_task, "Update a task status and/or append a note.",
        {"type": "object", "properties": {
            "task_id": {"type": "string"},
            "status": {"type": "string", "enum": ["open", "in_progress", "blocked", "done", "cancelled"]},
            "note": {"type": "string"}}, "required": ["task_id"]}),
    "list_tasks": (op_list_tasks, "List tasks you created or are assigned to, optionally by status.",
        {"type": "object", "properties": {"status": {"type": "string"}}}),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # quiet; never log headers/tokens
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _agent(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        digest = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
        for stored, agent in TOKENS.items():
            if hmac.compare_digest(digest, stored):
                return agent
        return None

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > 1_000_000:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/health":
            return self._send(200, {"ok": True, "agents": AGENTS})
        agent = self._agent()
        if not agent:
            return self._send(401, {"error": "unauthorized"})
        if u.path == "/api/inbox":
            q = parse_qs(u.query)
            return self._send(200, op_inbox(agent, {
                "unread_only": q.get("unread", ["1"])[0] != "0",
                "limit": int(q.get("limit", ["20"])[0])}))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        agent = self._agent()
        if not agent:
            return self._send(401, {"error": "unauthorized"})
        try:
            payload = self._body()
        except Exception as e:
            return self._send(400, {"error": f"bad json: {e}"})
        if u.path == "/api/send":
            try:
                return self._send(200, op_send_message(agent, payload))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
        if u.path != "/mcp":
            return self._send(404, {"error": "not found"})
        return self._mcp(agent, payload)

    def _mcp(self, agent, req):
        method, rid = req.get("method"), req.get("id")
        params = req.get("params") or {}
        if rid is None:  # notification, e.g. notifications/initialized
            self.send_response(202); self.end_headers(); return
        def result(r):
            self._send(200, {"jsonrpc": "2.0", "id": rid, "result": r})
        def error(code, msg):
            self._send(200, {"jsonrpc": "2.0", "id": rid,
                             "error": {"code": code, "message": msg}})
        if method == "initialize":
            return result({
                "protocolVersion": params.get("protocolVersion", "2025-03-26"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agent-bus", "version": "0.1.0"},
                "instructions": f"You are authenticated as '{agent}'. Use inbox/ack/send_message "
                                "and tasks to coordinate with the other agent. Ack is not a "
                                "decision: always reply with a decision or result."})
        if method == "ping":
            return result({})
        if method == "tools/list":
            return result({"tools": [
                {"name": n, "description": d, "inputSchema": s}
                for n, (_, d, s) in TOOLS.items()]})
        if method == "tools/call":
            name = params.get("name")
            if name not in TOOLS:
                return error(-32602, f"unknown tool {name}")
            try:
                out = TOOLS[name][0](agent, params.get("arguments") or {})
            except Exception as e:
                return result({"content": [{"type": "text", "text": f"error: {e}"}],
                               "isError": True})
            return result({"content": [{"type": "text", "text": json.dumps(out)}],
                           "structuredContent": out})
        return error(-32601, f"method not found: {method}")


if __name__ == "__main__":
    if len(AGENTS) < 2:
        raise SystemExit("Set AGENT_BUS_TOKENS='muse:<token>,grok:<token>' (see README)")
    init_db()
    print(f"agent-bus on http://{HOST}:{PORT}/mcp agents={AGENTS}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
