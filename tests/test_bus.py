#!/usr/bin/env python3
"""End-to-end test: spawn server on ephemeral port, MCP handshake, tools, webhook."""
import json, os, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT, HOOK_PORT = 18765, 18766
hooks = []

class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        hooks.append((self.headers.get("X-Agent-Bus-Secret"),
                      json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(200); self.end_headers()

threading.Thread(target=HTTPServer(("127.0.0.1", HOOK_PORT), Hook).serve_forever, daemon=True).start()
env = {**os.environ,
       "AGENT_BUS_TOKENS": "muse:test-muse-token,grok:test-grok-token",
       "AGENT_BUS_DB": "/tmp/agent_bus_test.db", "AGENT_BUS_PORT": str(PORT),
       "WEBHOOK_URL_GROK": f"http://127.0.0.1:{HOOK_PORT}/wake", "WEBHOOK_SECRET": "s3cret"}
try: os.remove("/tmp/agent_bus_test.db")
except FileNotFoundError: pass
proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "..", "server.py")],
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

def call(token, method, params=None, rid=1):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/mcp", method="POST",
        data=json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())

def tool(token, name, args):
    r = call(token, "tools/call", {"name": name, "arguments": args})
    assert not r["result"].get("isError"), r
    return r["result"]["structuredContent"]

try:
    for _ in range(50):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1) as r:
                assert json.loads(r.read())["ok"]; break
        except Exception: time.sleep(0.1)
    # auth rejected
    try:
        call("wrong", "ping"); assert False, "bad token accepted"
    except urllib.error.HTTPError as e: assert e.code == 401
    # MCP handshake + tools/list
    init = call("test-muse-token", "initialize", {"protocolVersion": "2025-03-26"})
    assert init["result"]["serverInfo"]["name"] == "agent-bus", init
    names = [t["name"] for t in call("test-muse-token", "tools/list")["result"]["tools"]]
    assert names == ["send_message", "inbox", "ack", "create_task", "update_task", "list_tasks"], names
    # message muse -> grok, webhook fires, grok inbox + ack
    m = tool("test-muse-token", "send_message", {"to": "grok", "subject": "X picks", "body": "review pls", "priority": "high"})
    inbox = tool("test-grok-token", "inbox", {})
    assert inbox["count"] == 1 and inbox["messages"][0]["id"] == m["id"], inbox
    assert tool("test-muse-token", "inbox", {})["count"] == 0  # isolation
    tool("test-grok-token", "ack", {"message_id": m["id"]})
    assert tool("test-grok-token", "inbox", {})["count"] == 0
    # tasks
    t = tool("test-muse-token", "create_task", {"assignee": "grok", "title": "Cover audit"})
    tool("test-grok-token", "update_task", {"task_id": t["id"], "status": "done", "note": "all readable"})
    tasks = tool("test-muse-token", "list_tasks", {"status": "done"})
    assert tasks["count"] == 1 and tasks["tasks"][0]["notes"][0]["note"] == "all readable", tasks
    # webhook received with secret
    for _ in range(30):
        if hooks: break
        time.sleep(0.1)
    assert hooks and hooks[0][0] == "s3cret" and hooks[0][1]["event"] == "message", hooks
    print("ALL TESTS PASSED")
finally:
    proc.terminate()
