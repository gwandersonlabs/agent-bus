import base64, gzip, json, os, subprocess, sys
CLI=os.environ.get('MANUFACT_CLI', 'manufact-connector-cli')
SERVER=os.environ['MANUFACT_SERVER_ID']  # your hosted MCP server ID
INTENT='Deploy private agent message bus MCP server'
def run(cmd,args):
    r=subprocess.run([CLI,cmd,'--arguments-json',json.dumps(args)],capture_output=True,text=True,timeout=180)
    print(cmd,'exit',r.returncode)
    out=r.stdout.strip()
    # print only structured summary, never env values (CLI does not return them)
    try:
        d=json.loads(out); print(json.dumps(d.get('structuredContent',d))[:1200])
        if d.get('isError'): print('ISERROR',out[:500]); sys.exit(1)
        return d.get('structuredContent',{})
    except Exception:
        print(out[:1200]); print(r.stderr[:500])
        if r.returncode: sys.exit(1)
        return {}
hashes=json.load(open(os.path.expanduser('~/.config/agent-bus/token-hashes.json')))
src=open(os.path.join(os.path.dirname(__file__), 'server.mjs'), 'rb').read()
b64=base64.b64encode(gzip.compress(src,9)).decode()
# Source rides in env-var chunks: embedding it in startCommand hit the
# CLI's length limit once the OAuth layer landed (~9.8k chars).
chunks=[b64[i:i+4000] for i in range(0,len(b64),4000)]
envs={'AGENT_BUS_TOKEN_HASHES':','.join(f'{k}:{v}' for k,v in hashes.items()),
      'AGENT_BUS_HOST':'0.0.0.0','AGENT_BUS_DB':'/tmp/agent-bus.json',
      'AGENT_BUS_PUBLIC_URL':os.environ.get('AGENT_BUS_PUBLIC_URL', 'https://your-bus-host.example.com')}
for i,c in enumerate(chunks,1): envs[f'AGENT_BUS_SRC_{i}']=c
existing={} if os.environ.get('SKIP_ENV') else run('get_server_environment_variables',{'serverId':SERVER,'user_intent':INTENT})
bykey={v.get('key'):v for v in existing.get('variables',[])} if isinstance(existing,dict) else {}
print('existing env keys',sorted(n for n in bykey if n))
for k,v in ({} if os.environ.get('SKIP_ENV') else envs).items():
    if k in bykey:
        if k.endswith('HASHES') or '_SRC_' in k:  # roster/code must propagate
            run('update_environment_variable',{'serverId':SERVER,'variableId':bykey[k]['variableId'],'value':v,'sensitive':k.endswith('HASHES'),'user_intent':INTENT})
        else: print('skip existing',k)
        continue
    run('create_environment_variable',{'serverId':SERVER,'key':k,'value':v,'sensitive':k.endswith('HASHES'),'user_intent':INTENT})
joined='+'.join(f'process.env.AGENT_BUS_SRC_{i}' for i in range(1,len(chunks)+1))
start=("node --input-type=module -e \"import zlib from 'node:zlib';import fs from 'node:fs';"
       f"fs.writeFileSync('/tmp/server.mjs',zlib.gunzipSync(Buffer.from({joined},'base64')));"
       "await import('/tmp/server.mjs')\"")
print('startCommand chars',len(start),'src chunks',len(chunks))
run('update_server_deployment_settings',{'serverId':SERVER,'startCommand':start,'port':3000,'user_intent':INTENT})
dep=run('deploy',{'serverId':SERVER,'user_intent':INTENT})
print('DEPLOYMENT',json.dumps(dep)[:800])
