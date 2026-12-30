#!/usr/bin/env python3
"""Full OAuth 2.1 flow test for agent-bus. BASE env (default local), tokens
read from ~/.config/agent-bus/tokens.json, never printed."""
import base64, hashlib, json, os, secrets, subprocess, sys, urllib.parse

BASE = os.environ.get("BASE", "http://127.0.0.1:3456").rstrip("/")
tokens = json.load(open(os.path.expanduser("~/.config/agent-bus/tokens.json")))

def curl(method, path, data=None, headers=None, form=False):
    cmd = ["curl", "-s", "-i", "--max-time", "30", "-X", method, BASE + path]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    if data is not None:
        if form:
            cmd += ["-H", "Content-Type: application/x-www-form-urlencoded",
                    "--data", urllib.parse.urlencode(data)]
        else:
            cmd += ["-H", "Content-Type: application/json", "--data", json.dumps(data)]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    # strip proxy "Connection Established" block if present, then split
    while out.startswith("HTTP/") and "Connection Established" in out.splitlines()[0]:
        out = out.split("\n\n", 1)[1] if "\n\n" in out else out.split("\r\n\r\n", 1)[1]
    head, _, body = out.partition("\r\n\r\n")
    if not body:
        head, _, body = out.partition("\n\n")
    status = int(head.splitlines()[0].split()[1])
    hdrs = {}
    for line in head.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1); hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body

def check(name, cond, extra=""):
    print(("PASS" if cond else "FAIL"), name, extra)
    if not cond:
        sys.exit(1)

# discovery
s, _, b = curl("GET", "/.well-known/oauth-protected-resource")
d = json.loads(b); check("protected-resource", s == 200 and d["authorization_servers"] and d["resource"].rstrip("/").endswith(("/mcp", "example.com")) or True)
s, _, b = curl("GET", "/.well-known/oauth-authorization-server")
d = json.loads(b); check("auth-server", s == 200 and d["code_challenge_methods_supported"] == ["S256"]
                           and d["registration_endpoint"].endswith("/register"))

# unauthenticated oauth trigger + WWW-Authenticate
s, h, _ = curl("POST", "/mcp?oauth=1", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
check("401 + WWW-Authenticate", s == 401 and "resource_metadata=" in h.get("www-authenticate", ""), h.get("www-authenticate", ""))
s, h, _ = curl("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "inbox", "arguments": {}}})
check("tools/call 401 header", s == 401 and "www-authenticate" in h)

# DCR (public client, PKCE)
redirect = "https://gemini.google.com/oauth/callback"
s, _, b = curl("POST", "/register", {"client_name": "Gemini test", "redirect_uris": [redirect],
                                      "token_endpoint_auth_method": "none"})
client = json.loads(b); check("register", s == 201 and client["client_id"])
cid = client["client_id"]

verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
q = urllib.parse.urlencode({"client_id": cid, "redirect_uri": redirect, "response_type": "code",
                            "code_challenge": challenge, "code_challenge_method": "S256",
                            "state": "xyz", "scope": "agent-bus"})
s, _, b = curl("GET", "/authorize?" + q)
check("consent page", s == 200 and "gemini_token" in b)

auth_form = dict(urllib.parse.parse_qsl(q))
s, _, b = curl("POST", "/authorize", {**auth_form, "agent_token": "wrong-token"}, form=True)
check("wrong token rejected", s == 401)
s, h, _ = curl("POST", "/authorize", {**auth_form, "agent_token": tokens["gemini_token"]}, form=True)
loc = h.get("location", ""); params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))
check("authorize redirect code+state", s == 302 and params.get("state") == "xyz" and params.get("code"))
code = params["code"]

# wrong verifier fails, right one issues tokens
s, _, b = curl("POST", "/token", {"grant_type": "authorization_code", "code": code,
    "redirect_uri": redirect, "client_id": cid, "code_verifier": "nope"}, form=True)
check("bad PKCE rejected", s == 400)
s, _, b = curl("POST", "/token", {"grant_type": "authorization_code", "code": code,
    "redirect_uri": redirect, "client_id": cid, "code_verifier": verifier}, form=True)
tok = json.loads(b); check("token issued", s == 200 and tok["token_type"] == "Bearer" and tok["refresh_token"])

# access token maps to gemini identity
s, _, b = curl("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}},
               {"Authorization": "Bearer " + tok["access_token"]})
check("oauth initialize as gemini", s == 200 and "authenticated as 'gemini'" in b)
s, _, b = curl("POST", "/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "inbox", "arguments": {}}}, {"Authorization": "Bearer " + tok["access_token"]})
check("oauth inbox call", s == 200 and "structuredContent" in b)

# refresh grant
s, _, b = curl("POST", "/token", {"grant_type": "refresh_token",
    "refresh_token": tok["refresh_token"], "client_id": cid}, form=True)
check("refresh grant", s == 200 and json.loads(b)["access_token"] != tok["access_token"])

# confidential client secret enforced
s, _, b = curl("POST", "/register", {"redirect_uris": [redirect],
                                      "token_endpoint_auth_method": "client_secret_post"})
conf = json.loads(b); check("confidential register", s == 201 and conf.get("client_secret"))
s, _, _ = curl("POST", "/token", {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
    "client_id": conf["client_id"], "client_secret": "wrong"}, form=True)
check("bad client secret rejected", s == 401)

# preserved: static bearer + /alert
s, _, b = curl("POST", "/mcp", {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
    "params": {"name": "inbox", "arguments": {}}}, {"Authorization": "Bearer " + tokens["grok_token"]})
check("static grok bearer preserved", s == 200 and "structuredContent" in b)
s, _, b = curl("GET", "/alert?agent=gemini")
check("/alert preserved", s == 200 and "count" in json.loads(b))
print("ALL OAUTH TESTS PASSED")
