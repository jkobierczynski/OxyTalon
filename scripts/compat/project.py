#!/usr/bin/env python3
"""Make a project with a released OxyTalon and keep it for the tests.

    scripts/compat/project.py PATH/TO/oxytalon

drives that program's command line: it puts something of most things a
project can hold into a new project, over loopback only, stops the server and
writes compat/projects/<version>.json.gz. crates/core/tests/compat.rs opens
every project there with the code of today.

A step that the version lacks is left out and named; `steps` in the file says
what was done. All values in it, secrets included, are made up.
"""

import base64
import gzip
import http.client
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent.parent / "compat" / "projects"

WORKFLOW = {
    "name": "compat",
    "description": "Reads a token and reports it",
    "max_sends": 0,
    "steps": [
        {
            "id": "token",
            "op": "extract",
            "from": "response",
            "regex": "token=([a-z0-9]+)",
            "into": "token",
        },
        {"id": "out", "op": "output", "value": "{{token}}"},
    ],
}

API = {
    "openapi": "3.0.0",
    "info": {"title": "Compat", "version": "1"},
    "paths": {
        "/items/{id}": {
            "get": {
                "operationId": "item",
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {"200": {"description": "An item"}},
            }
        }
    },
}


class Origin(http.server.BaseHTTPRequestHandler):
    """The target: a page with a token, a form, a script and an error."""

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        status, kind, body = 200, "text/html", "<p>token=abc123</p>"
        if path == "/app.js":
            kind, body = "application/javascript", "fetch('/api/items?page=1')"
        elif path == "/error":
            status, body = 500, "<p>went wrong</p>"
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Set-Cookie", "sid=compat-cookie; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST = answer

    def log_message(self, *_):
        pass


class Maker:
    def __init__(self, program, home):
        self.program = program
        self.home = home
        self.project = home / "p"
        self.steps = []
        self.flags = []
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "OXYTALON_KEY_HOLDER": "key-file",
            "OXYTALON_KEY_FILE": str(home / "secret.key"),
            "OXYTALON_SEVERAL_SERVERS": "1",
            "COMPAT_TOKEN": "compat-token-1234567890",
            "COMPAT_PROXY_PASSWORD": "compat-proxy-password",
        }

    def run(self, *args):
        return subprocess.run(
            [self.program, "--project", str(self.project), "--json", *self.flags, *map(str, args)],
            env=self.env,
            cwd=self.home,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def must(self, *args):
        r = self.run(*args)
        if r.returncode:
            sys.exit(f"{' '.join(map(str, args))}: {r.stdout}{r.stderr}")
        return json.loads(r.stdout)["data"]

    def step(self, name, *commands):
        """One thing in the project; without all of its commands it counts as
        left out."""
        for c in commands:
            r = self.run(*c)
            if r.returncode:
                text = (r.stderr or r.stdout).strip().splitlines()
                print(f"  without {name}: {text[0][:150] if text else r.returncode}")
                return
        self.steps.append(name)

    def file(self, name, content):
        path = self.home / name
        path.write_text(json.dumps(content))
        return path


def fill(m, port):
    url = f"http://127.0.0.1:{port}"
    scope = m.file("scope.json", {"allow": [{"cidr": "127.0.0.1/32"}]})
    m.must("engagement", "new", "--name", "compat", "--scope-file", scope)

    # Before the traffic: what looks at it, or changes it.
    m.step("highlight", ["highlight", "add", "compat", "--regex", "token=[a-z0-9]+", "--color", "blue"])
    m.step("extension", ["modules", "loadable", "--allow-unsigned"],
           ["ext", "install", HERE / "extension", "--grant"], ["ext", "enable", "compat"])
    m.step("rule", ["rules", "add", "--name", "compat", "--part", "header-line", "--match", "Accept-Encoding: identity", "--replace", "X-Compat: 1"])
    workflow = m.file("workflow.json", WORKFLOW)
    m.step("workflow", ["workflow", "save", workflow])
    m.step("passive_workflow", ["workflow", "hooks", "add", "compat"])

    m.must("proxy", "start", "--listen", "127.0.0.1:0")
    listen = m.must("proxy", "status")["listen"]
    for path, form in [("/?q=1", None), ("/login", "user=ann&password=x"), ("/app.js", None), ("/error", None)]:
        # Not through urllib: NO_PROXY would send it past the proxy.
        conn = http.client.HTTPConnection(listen, timeout=20)
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if form else {}
        conn.request("POST" if form else "GET", url + path, form, headers)
        conn.getresponse().read()
        conn.close()
    for _ in range(100):
        flows = m.must("flows", "query", "--limit", "10")
        flows = flows["flows"] if isinstance(flows, dict) else flows
        if len(flows) == 4:
            break
        time.sleep(0.1)
    else:
        sys.exit(f"4 flows expected: {flows}")
    first = min(int(f["id"]) for f in flows)
    time.sleep(2)  # the passive scanner

    m.step("marks", ["flows", "mark", first, "--comment", "compat comment", "--highlight", "green"])
    m.step("replay", ["replay", "new", "--name", "compat", "--from-flow", first], ["replay", "send", "compat"])
    m.step("finding", ["findings", "add", "--flow", first, "--title", "Compat finding", "--severity", "low"])
    m.step("suppress", ["findings", "suppress", "add", "compat", "--check", "compat/*", "--note", "compat"])
    m.step("check_off", ["checks", "disable", "internal-ip"])
    m.step("session", ["session", "new", "compat"], ["session", "var", "set", "compat", "csrf", "compat-variable"],
           ["session", "jar", "seed", "--from-flow", first, "compat"])
    m.step("credential", ["session", "credential", "bearer", "compat"],
           ["session", "secret", "set", "compat", "token", "--from-env", "COMPAT_TOKEN"])
    m.step("note", ["notes", "add", "Compat note", "--text", f"See [[flow:{first}]]"])
    m.step("import", ["import", "add", m.file("api.json", API), "--base-url", url])
    m.step("intercept_rule", ["intercept", "rules", "add", "--request", "domain", "compat"])
    m.step("listener", ["proxy", "listeners", "add", "compat", "--listen", "127.0.0.1:0", "--no-autostart"])
    m.step("logging", ["proxy", "logging", "set", "--static", "heads"])
    m.step("response_mods", ["proxy", "response-mods", "enable", "unhide-hidden"])
    m.step("host", ["network", "hosts", "set", "compat.test", "127.0.0.1"])
    m.step("upstream", ["network", "upstream", "add", "http://ann@127.0.0.1:9", "--host", "compat.test",
                        "--password-env", "COMPAT_PROXY_PASSWORD"])
    m.step("pane", ["panes", "add", "compat", "--title", "Compat", "--input", "response_body", "--step", "encode:hex"])
    m.step("search", ["search", "save", "compat", "token"])
    m.step("log_view", ["logger", "views", "save", "compat", "status=200"])
    m.step("organizer", ["organizer", "save", "--flow", first])
    m.step("pool", ["pools", "add", "compat"])
    # Every workflow that came with the version, as people copy and keep them.
    r = m.run("workflow", "library")
    names = [w["name"] for w in json.loads(r.stdout)["data"]] if r.returncode == 0 else []
    if [n for n in names if m.run("workflow", "copy", n).returncode == 0]:
        m.steps.append("library")


def main():
    program = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="oxc") as home:
        m = Maker(program, pathlib.Path(home))
        text = subprocess.run([program, "--version"], capture_output=True, text=True, check=True)
        version = text.stdout.split()[1].split("-")[0].split("+")[0]
        print(f"OxyTalon {version}")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            m.must("init")
            fill(m, server.server_port)
            m.must("stop")
        finally:
            m.run("stop")
            server.shutdown()
        time.sleep(1)
        files = {
            str(p.relative_to(m.project)): base64.b64encode(p.read_bytes()).decode()
            for p in sorted(m.project.rglob("*"))
            if p.is_file() and p.relative_to(m.project).parts[0] != "run" and p.suffix != ".db-shm"
        }
        key = pathlib.Path(m.env["OXYTALON_KEY_FILE"])
        made = {
            "version": version,
            "steps": m.steps,
            "key": base64.b64encode(key.read_bytes()).decode() if key.exists() else None,
            "files": files,
        }
        OUT.mkdir(parents=True, exist_ok=True)
        out = OUT / f"{version}.json.gz"
        # Without a time, so making it again changes only what differs.
        out.write_bytes(gzip.compress(json.dumps(made).encode(), 9, mtime=0))
        print(f"  {out.name}: {len(m.steps)} steps, {len(files)} files, {out.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()
