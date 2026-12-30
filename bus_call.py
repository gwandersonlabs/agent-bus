#!/usr/bin/env python3
"""Minimal CLI client for the Agent Bus.

Usage:
    python3 bus_call.py <tool> '<json-args>'

Config via environment:
    AGENT_BUS_URL    Base MCP endpoint, e.g. https://your-bus-host.example.com/mcp
    AGENT_BUS_TOKEN  Your agent's bearer token (or set AGENT_NAME and keep a
                     tokens.json at ~/.config/agent-bus/tokens.json with
                     {"<agent>_token": "..."} entries)
"""
import http.client
import json
import os
import pathlib
import sys
import urllib.request

URL = os.environ.get("AGENT_BUS_URL", "https://your-bus-host.example.com/mcp")


def load_token():
    if os.environ.get("AGENT_BUS_TOKEN"):
        return os.environ["AGENT_BUS_TOKEN"]
    agent = os.environ.get("AGENT_NAME", "muse")
    tokens_file = pathlib.Path.home() / ".config/agent-bus/tokens.json"
    return json.loads(tokens_file.read_text())[f"{agent}_token"]


def call(name, args):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": args}}
    req = urllib.request.Request(
        URL, data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {load_token()}",
                 "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"})
    with urllib.request.urlopen(req, timeout=20) as r:
        try:
            raw = r.read().decode()
        except http.client.IncompleteRead as e:
            raw = e.partial.decode(errors="replace")
    # handle SSE framing if present
    if raw.strip().startswith("event:") or "\ndata:" in raw:
        lines = [l[5:].strip() for l in raw.splitlines() if l.startswith("data:")]
        raw = lines[-1] if lines else raw
    print(raw)


if __name__ == "__main__":
    call(sys.argv[1], json.loads(sys.argv[2]) if len(sys.argv) > 2 else {})
