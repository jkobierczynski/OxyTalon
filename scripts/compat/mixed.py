#!/usr/bin/env python3
"""Try two versions of OxyTalon together.

    scripts/compat/mixed.py SERVER CLIENT

fills a project (see project.py) with CLIENT's command line while SERVER is
the server, and calls every read-only tool of CLIENT's MCP server that needs
no arguments. What both versions can do alone must work with the two
together; what does not is listed, and the exit code is 1.
"""

import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import http.server

import project


def tools(m):
    """The read-only tools that answer without arguments."""
    p = subprocess.Popen(
        [m.program, "--project", str(m.project), "--no-start", "mcp"],
        env=m.env, cwd=m.home, text=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )

    def call(id, method, params):
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": id, "method": method, "params": params}) + "\n")
        p.stdin.flush()
        for line in p.stdout:
            answer = json.loads(line)
            if answer.get("id") == id:
                return answer
        sys.exit(f"the MCP server ended at {method} {params.get('name', '')}")

    watch = threading.Timer(60, p.kill)
    watch.start()
    try:
        call(0, "initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "compat", "version": "1"},
        })
        p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        works = []
        for i, t in enumerate(call(1, "tools/list", {})["result"]["tools"], 2):
            if not t.get("annotations", {}).get("readOnlyHint") or t["inputSchema"].get("required"):
                continue
            result = call(i, "tools/call", {"name": t["name"], "arguments": {}}).get("result")
            if result and not result.get("isError"):
                works.append(f"tool {t['name']}")
        return works
    finally:
        watch.cancel()
        p.stdin.close()
        p.kill()
        p.wait()


def together(server, client, port):
    with tempfile.TemporaryDirectory(prefix="oxc") as home:
        s = project.Maker(server, pathlib.Path(home))
        s.must("init")
        s.must("status")
        c = project.Maker(client, pathlib.Path(home))
        c.flags = ["--no-start"]
        try:
            project.fill(c, port)
            return c.steps + tools(c)
        finally:
            s.run("stop")


def main():
    server, client = (str(pathlib.Path(p).resolve()) for p in sys.argv[1:3])
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), project.Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = origin.server_port
    print("the server's version alone:")
    both = set(together(server, server, port))
    print("the client's version alone:")
    both &= set(together(client, client, port))
    print("together:")
    lost = sorted(both - set(together(server, client, port)))
    for what in lost:
        print(f"BROKEN: {what}")
    print(f"{len(both) - len(lost)} of {len(both)} things work with both")
    if lost or not both:
        sys.exit(1)


if __name__ == "__main__":
    main()
