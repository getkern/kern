"""Talk to kern-mcp the way an MCP client does: initialize, list the tools, run code.

    python3 06-mcp-server.py

The client config is one line, in Cursor, Claude Desktop, LM Studio or Claude Code:
    { "mcpServers": { "kern": { "command": "kern-mcp" } } }
"""
import json
import subprocess

p = subprocess.Popen(["kern-mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def call(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline()) if "id" in msg else None


init = call({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "example", "version": "1"}}})
print("server:", init["result"]["serverInfo"]["name"], init["result"]["serverInfo"]["version"])
call({"jsonrpc": "2.0", "method": "notifications/initialized"})

tools = call({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
print("tools:", ", ".join(t["name"] for t in tools["result"]["tools"]))

r = call({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
    "name": "run_code", "arguments": {"code": "print(6 * 7)"}}})
print("run_code:", r["result"]["content"][0]["text"].strip())

p.stdin.close()
p.wait(timeout=60)
