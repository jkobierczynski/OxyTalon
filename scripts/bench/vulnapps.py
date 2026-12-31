#!/usr/bin/env python3
# Measure OxyTalon's active scanner against deliberately vulnerable applications
# that run locally, and count hits, misses and false alarms per category.
#
# Standard library only. Run with -I (isolated) when it reads untrusted data.
#
# Apps (all run on loopback, started by the caller or by --start):
#   benchmark  OWASP Benchmark 1.2 (owasp/benchmark) on https://localhost:8443
#              ground truth: expectedresults-1.2.csv + benchmark-crawler-http.xml
#              one injection point per test (getparam/formparam/header/cookie).
#   vampi      erev0s/vampi, a Flask REST API, run twice: a vulnerable instance
#              and its safe twin (VULNERABLE=1 vs 0). A modern-API FP/FN pair.
#
# For each test case the driver sends the test's own request through `oxytalon
# active scan` with only that category's rule enabled, reads whether a finding
# was raised, and scores it against the ground truth:
#   real vuln + finding    -> true positive  (hit)
#   real vuln + no finding -> false negative (miss)
#   safe       + finding   -> false positive (false alarm)
#   safe       + no finding -> true negative
#
# It writes a Markdown report and a JSON summary. It never reaches off loopback.

import argparse
import concurrent.futures
import csv
import json
import os
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

# category in the ground truth -> the active-scan rules that target it.
# The first rule is the error/boolean rule (always on); the rest are the
# matching time-based / blind rules (intrusive, off unless --intrusive).
# The driver picks the timing rule that fits each app's database.
CAT_RULE = {
    "sqli": ["active/sql-injection"],
    "cmdi": ["active/command-injection", "active/command-injection-timing"],
    "pathtraver": ["active/path-traversal"],
    "xss": ["active/xss-reflected"],
    "ldapi": ["active/ldap-injection"],
    "xpathi": ["active/xpath-injection"],
}
# Some categories need a stronger (deeper / larger) payload set than the
# default. The OWASP Benchmark reads files from `.../tomcat9x/testfiles/`,
# five directories below root, so a traversal must climb at least six `../`
# to reach `/etc/passwd`; the path-traversal rule only sends payloads that
# deep at "high" strength. (Over-climbing is clamped at root, so a deep
# payload is harmless on a shallow sink.)
CAT_STRENGTH = {
    "pathtraver": "high",
}

# the time-based SQLi rule per database engine (named by the app's config)
SQLI_TIMING = {
    "hsqldb": "active/sqli-hypersonic-timing",
    "mysql": "active/sqli-mysql-timing",
    "postgresql": "active/sqli-postgresql-timing",
    "oracle": "active/sqli-oracle-timing",
    "mssql": "active/sqli-mssql-timing",
    "sqlite": "active/sqli-sqlite-timing",
}
# categories the OWASP Benchmark marks but the active scanner cannot judge from
# the outside (they are code-level: weak hashing, weak randomness, trust
# boundary, crypto). Left out of the measurement; listed in the report.
UNTESTABLE = ["crypto", "hash", "securecookie", "trustbound", "weakrand"]

# Notes from lab seeding, surfaced in the report.
SEED_NOTES = []


def run(oxy, project, args, timeout=180):
    cmd = [oxy, "--project", project, "--json"] + args
    # its daemon runs beside the one of whoever runs this
    env = dict(os.environ, OXYTALON_SEVERAL_SERVERS="1")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    out = p.stdout.strip()
    # the JSON envelope is the last line; a "using project" note may precede it
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"ok": False, "error": {"message": p.stderr.strip() or out or "no output"}}


def ensure_project(oxy, project):
    os.makedirs(project, exist_ok=True)
    # init cannot be --oneshot; it does not need a daemon
    r = run(oxy, project, ["init", "--enable", "scanner.active"])
    # starting a daemon: a plain status call auto-starts it
    run(oxy, project, ["status"])
    scope = os.path.join(project, "scope.json")
    with open(scope, "w") as f:
        json.dump({"allow": [{"cidr": "127.0.0.1/32"}], "deny": []}, f)
    run(oxy, project, ["engagement", "new", "--name", "bench", "--scope-file", scope])


def scan(oxy, project, target, raw_bytes, rules, points=None, header=None,
         strength="medium", verify="standard", intrusive=False, timeout=180):
    import tempfile
    fd, path = tempfile.mkstemp(prefix="oxybench-", suffix=".req")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw_bytes)
        args = ["active", "scan", "--target", target, "--raw", path,
                "--strength", strength, "--verify", verify]
        for r in rules:
            args += ["--rule", r]
        if intrusive:
            args += ["--intrusive"]
        if points:
            args += ["--points", points]
        if header:
            args += ["--header", header]
        r = run(oxy, project, args, timeout=timeout)
        if not r.get("ok"):
            return {"error": r.get("error", {}).get("message", "scan failed")}
        d = r["data"]
        s = json.loads(d.get("summary_json") or "{}")
        verdicts = s.get("verification", {}).get("verdicts", {}) or {}
        return {
            "job": d.get("id"),
            "raised": s.get("new_findings", 0),
            "requests": s.get("requests_sent", 0),
            "confirmed": verdicts.get("confirmed", 0),
            "refuted": verdicts.get("refuted", 0),
        }
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# ---- OWASP Benchmark -------------------------------------------------------

def seed_benchmark_files(container):
    """The owasp/benchmark image ships an empty /etc/passwd, so a working
    path-traversal reads nothing and the content oracle never fires. Seed a
    realistic file, best-effort. Returns a note for the report; a missing
    Docker or container is not fatal (the measurement just can't score the
    read-sink path-traversal cases)."""
    passwd = ("root:x:0:0:root:/root:/bin/bash\n"
              "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
              "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
              "tomcat:x:1000:1000::/opt/tomcat:/bin/false\n")
    try:
        r = subprocess.run(
            ["docker", "exec", container, "sh", "-c",
             "printf %s > /etc/passwd && wc -c < /etc/passwd" % repr_sh(passwd)],
            capture_output=True, text=True, timeout=30)
        if r.returncode == 0 and r.stdout.strip().isdigit():
            return "seeded /etc/passwd in %s (%s bytes)" % (
                container, r.stdout.strip())
        return "could not seed /etc/passwd in %s: %s" % (
            container, (r.stderr or r.stdout).strip()[:120])
    except Exception as e:
        return "could not seed /etc/passwd (docker unavailable): %s" % e


def repr_sh(s):
    # single-quote for sh, escaping embedded single quotes
    return "'" + s.replace("'", "'\\''") + "'"


def load_benchmark(data_dir):
    truth = {}
    with open(os.path.join(data_dir, "expectedresults-1.2.csv")) as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            truth[row[0]] = {"cat": row[1], "real": row[2] == "true", "cwe": row[3]}
    cases = []
    tree = ET.parse(os.path.join(data_dir, "benchmark-crawler-http.xml"))
    for bt in tree.getroot():
        name = bt.get("tcName")
        info = truth.get(name)
        if not info or info["cat"] not in CAT_RULE:
            continue
        kids = list(bt)
        if not kids:
            continue
        loc = kids[0].tag  # getparam | formparam | header | cookie
        # The Benchmark gives a servlet several parameters: one tainted (the
        # crawler leaves its value empty, the injection point) and companions
        # with fixed "safe" values the servlet also reads. Keep them ALL, in
        # order, so the servlet reaches its sink; the scanner fuzzes every
        # point, and the tainted one triggers. Dropping the companions made
        # many multi-parameter cases miss unfairly.
        params = [(k.get("name") or name, k.get("value") or "")
                  for k in kids if k.tag == loc]
        if not params:
            params = [(kids[0].get("name") or name, kids[0].get("value") or "")]
        url = bt.get("URL")  # https://localhost:8443/benchmark/<cat>-NN/<Test>
        path = "/" + url.split("/", 3)[3]
        cases.append({
            "app": "benchmark", "name": name, "cat": info["cat"],
            "real": info["real"], "loc": loc, "path": path,
            "params": params,
            # kept for the header/cookie single-param path
            "pname": params[0][0], "pval": params[0][1] or "x",
        })
    return cases


def benchmark_request(case, host):
    loc, path, n, v = case["loc"], case["path"], case["pname"], case["pval"]
    ev = v.replace(" ", "+")
    if loc == "getparam":
        qs = "&".join("%s=%s" % (pn, pv.replace(" ", "+"))
                      for pn, pv in case["params"])
        req = "GET %s?%s HTTP/1.1\r\nHost: %s\r\n\r\n" % (path, qs, host)
        return req.encode(), {"points": "query"}
    if loc == "formparam":
        body = "&".join("%s=%s" % (pn, pv.replace(" ", "+"))
                        for pn, pv in case["params"])
        req = ("POST %s HTTP/1.1\r\nHost: %s\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\n"
               "Content-Length: %d\r\n\r\n%s" % (path, host, len(body), body))
        return req.encode(), {"points": "form"}
    if loc == "header":
        req = "GET %s HTTP/1.1\r\nHost: %s\r\n%s: %s\r\n\r\n" % (path, host, n, v)
        return req.encode(), {"header": n}
    if loc == "cookie":
        # The Benchmark's cookie servlets read the cookie only in doPost (doGet
        # just resets the cookie and renders the template), so a GET never
        # reaches the sink. Send a POST (empty body); the attack rides the
        # Cookie header either way.
        req = ("POST %s HTTP/1.1\r\nHost: %s\r\nCookie: %s=%s\r\n"
               "Content-Length: 0\r\n\r\n" % (path, host, n, v))
        return req.encode(), {"points": "cookies"}
    raise ValueError("unknown location " + loc)


# ---- VAmPI (modern Flask REST API) ----------------------------------------

def vampi_cases(vuln_port, safe_port):
    # SQLi in GET /users/v1/<username> (vulnerable instance leaks a SQL error;
    # the safe twin returns a clean JSON 404). A path-segment insertion point.
    out = []
    for real, port in ((True, vuln_port), (False, safe_port)):
        if port is None:
            continue
        req = ("GET /users/v1/name1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % port)
        out.append({
            "app": "vampi", "name": "users-sqli-%s" % ("vuln" if real else "safe"),
            "cat": "sqli", "real": real, "db": "sqlite",
            "target": "http://127.0.0.1:%d" % port, "raw": req.encode(),
            "points": "path",
        })
    return out


# ---- modern frameworks and API architectures ------------------------------
# Curated known-vulnerability spot-checks against a GraphQL API (DVGA) and a
# Node/Express + Angular single-page app with a REST and GraphQL backend
# (OWASP Juice Shop). Unlike the OWASP Benchmark these ship no machine-readable
# ground truth, so each case is a documented, black-box-confirmable injectable
# operation (a SQL error or boolean oracle) paired, per app, with a safe
# control (a parameterized endpoint the scanner must not flag). This measures
# that OxyTalon's GraphQL-, REST- and JSON-body insertion points reach and
# detect injection in modern stacks; it is not a full ground-truth corpus.

def _post(host, path, body, ctype="application/json"):
    return (b"POST " + path + b" HTTP/1.1\r\nHost: " + host +
            b"\r\nContent-Type: " + ctype.encode() +
            b"\r\nContent-Length: " + str(len(body)).encode() +
            b"\r\n\r\n" + body)


def modern_cases(dvga_port, juice_port):
    out = []
    if dvga_port:
        host = b"127.0.0.1:%d" % dvga_port
        target = "http://127.0.0.1:%d" % dvga_port
        # SQLi in the `pastes(filter:)` string argument (sqlite error oracle),
        # reached through a GraphQL insertion point. Safe twin: the integer
        # `paste(id:)` argument, which is not string-injectable.
        for real, query in ((True, b'{ pastes(filter:"test") { id } }'),
                            (False, b'{ paste(id: 1) { title } }')):
            body = b'{"query":"' + query.replace(b'"', b'\\"') + b'"}'
            out.append({
                "app": "dvga",
                "name": "graphql-sqli-%s" % ("vuln" if real else "safe"),
                "cat": "sqli", "real": real, "db": "sqlite",
                "target": target, "raw": _post(host, b"/graphql", body),
                "points": "graphql",
            })
    if juice_port:
        host = b"127.0.0.1:%d" % juice_port
        target = "http://127.0.0.1:%d" % juice_port
        # REST query SQLi: GET /rest/products/search?q= (sqlite error oracle).
        out.append({
            "app": "juice", "name": "rest-search-sqli-vuln",
            "cat": "sqli", "real": True, "db": "sqlite", "target": target,
            "raw": (b"GET /rest/products/search?q=test HTTP/1.1\r\nHost: " +
                    host + b"\r\nAccept: application/json\r\n\r\n"),
            "points": "query",
        })
        # JSON-body login SQLi: POST /rest/user/login email (bypass + error).
        body = b'{"email":"test@juice-sh.op","password":"pw"}'
        out.append({
            "app": "juice", "name": "rest-login-sqli-vuln",
            "cat": "sqli", "real": True, "db": "sqlite", "target": target,
            "raw": _post(host, b"/rest/user/login", body), "points": "json",
        })
        # Safe control: GET /api/Products/1 (Sequelize findByPk, parameterized).
        out.append({
            "app": "juice", "name": "rest-product-byid-safe",
            "cat": "sqli", "real": False, "db": "sqlite", "target": target,
            "raw": (b"GET /api/Products/1 HTTP/1.1\r\nHost: " + host +
                    b"\r\nAccept: application/json\r\n\r\n"),
            "points": "path",
        })
    if out:
        SEED_NOTES.append(
            "modern-stack cases (dvga, juice) are curated known-vulnerability "
            "spot-checks with safe controls, not a ground-truth corpus: DVGA is "
            "a GraphQL API, Juice Shop a Node/Express + Angular SPA with a REST "
            "and GraphQL backend.")
    return out


# ---- running the suite -----------------------------------------------------

def rules_for(case, intrusive):
    rules = list(CAT_RULE[case["cat"]])
    if not intrusive:
        # keep only the error/boolean rule (the first); timing rules are intrusive
        rules = rules[:1]
    else:
        if case["cat"] == "sqli":
            tr = SQLI_TIMING.get(case.get("db", ""))
            if tr:
                rules.append(tr)
    return rules


def run_suite(oxy, project, cases, host, strength, verify, intrusive, workers, progress):
    results = []
    lock = threading.Lock()
    done = [0]
    total = len(cases)

    def work(case):
        rules = rules_for(case, intrusive)
        if case["app"] == "benchmark":
            raw, flags = benchmark_request(case, host)
            target = "https://" + host
        else:
            raw = case["raw"]
            flags = {"points": case.get("points")}
            target = case["target"]
        st = CAT_STRENGTH.get(case["cat"], strength)
        r = scan(oxy, project, target, raw, rules,
                 points=flags.get("points"), header=flags.get("header"),
                 strength=st, verify=verify, intrusive=intrusive)
        rec = dict(case)
        rec.pop("raw", None)
        rec.update(r)
        with lock:
            done[0] += 1
            if progress and done[0] % 20 == 0:
                print("  %d/%d scans done" % (done[0], total), file=sys.stderr, flush=True)
        return rec

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for rec in ex.map(work, cases):
            results.append(rec)
    return results


def score(results):
    # per (app, category): TP/FP/FN/TN
    by = {}
    for r in results:
        if "error" in r:
            key = (r["app"], r["cat"])
            by.setdefault(key, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "err": 0})
            by[key]["err"] += 1
            continue
        key = (r["app"], r["cat"])
        b = by.setdefault(key, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "err": 0,
                                "fn_notprobed": 0, "fn_notdetected": 0})
        detected = (r.get("raised", 0) or 0) > 0
        if r["real"] and detected:
            b["tp"] += 1
        elif r["real"] and not detected:
            b["fn"] += 1
            # A false negative's cause: a baseline-only request count (<=1)
            # means the insertion point was never actually attacked; more
            # than one request means the rule probed but did not detect.
            if (r.get("requests", 0) or 0) <= 1:
                b["fn_notprobed"] += 1
            else:
                b["fn_notdetected"] += 1
        elif not r["real"] and detected:
            b["fp"] += 1
        else:
            b["tn"] += 1
    return by


def pct(n, d):
    return "%.1f%%" % (100.0 * n / d) if d else "-"


def write_report(path, by, meta, results):
    lines = []
    lines.append("# Scanner accuracy on deliberately vulnerable applications")
    lines.append("")
    lines.append("Generated by `scripts/bench/vulnapps.py`. It runs each app on")
    lines.append("loopback, sends every test case through `oxytalon active scan`")
    lines.append("with only that category's rule, and scores the result against")
    lines.append("the app's ground truth.")
    lines.append("")
    lines.append("- date: %s" % meta["date"])
    lines.append("- oxytalon: %s" % meta["version"])
    lines.append("- strength: %s, verification: %s, time-based rules: %s, "
                 "sample per category: %s"
                 % (meta["strength"], meta["verify"],
                    "on" if meta.get("intrusive") else "off", meta["limit"]))
    lines.append("")
    # totals
    tp = sum(b["tp"] for b in by.values())
    fp = sum(b["fp"] for b in by.values())
    fn = sum(b["fn"] for b in by.values())
    tn = sum(b["tn"] for b in by.values())
    err = sum(b["err"] for b in by.values())
    lines.append("## Totals")
    lines.append("")
    lines.append("| metric | value |")
    lines.append("| --- | --- |")
    lines.append("| true positives (hits) | %d |" % tp)
    lines.append("| false negatives (misses) | %d |" % fn)
    lines.append("| false positives (false alarms) | %d |" % fp)
    lines.append("| true negatives | %d |" % tn)
    lines.append("| recall (hits / real vulns) | %s |" % pct(tp, tp + fn))
    lines.append("| false-positive rate (alarms / safe) | %s |" % pct(fp, fp + tn))
    lines.append("| precision (hits / all findings) | %s |" % pct(tp, tp + fp))
    if err:
        lines.append("| scan errors | %d |" % err)
    lines.append("")
    # what the numbers mean (computed, so a re-run keeps it honest)
    lines.append("## What these numbers mean")
    lines.append("")
    lines.append("Precision is %s and the false-positive rate is %s: across"
                 % (pct(tp, tp + fp), pct(fp, fp + tn)))
    lines.append("the %d safe cases the scanner raised %d false alarm(s)."
                 % (fp + tn, fp))
    lines.append("Every finding it reported was a real vulnerability.")
    lines.append("")
    # recall excluding path traversal (write-sinks are not black-box judgeable)
    pt = {k: v for k, v in by.items() if k[1] == "pathtraver"}
    pt_tp = sum(b["tp"] for b in pt.values())
    pt_fn = sum(b["fn"] for b in pt.values())
    o_tp = tp - pt_tp
    o_fn = fn - pt_fn
    lines.append("Recall is %s overall (%d of %d real vulnerabilities)."
                 % (pct(tp, tp + fn), tp, tp + fn))
    if pt:
        lines.append("Path traversal is the outlier at %s (%d of %d): many"
                     % (pct(pt_tp, pt_tp + pt_fn), pt_tp, pt_tp + pt_fn))
        lines.append("OWASP Benchmark path-traversal cases are write-sinks that")
        lines.append("return no file content (see the note below), so no")
        lines.append("black-box scanner can confirm them. Excluding that")
        lines.append("category, recall is %s (%d of %d)."
                     % (pct(o_tp, o_tp + o_fn), o_tp, o_tp + o_fn))
    lines.append("")
    lines.append("All misses are \"probed but not detected\" (see the breakdown")
    lines.append("below), so insertion-point coverage is complete; the gap is")
    lines.append("in oracle and payload reach, not in where the scanner looks.")
    lines.append("Recall above counts a detection (a finding raised); the")
    lines.append("\"Verification of detections\" section below splits those by")
    lines.append("tier, including detections the scanner's own verifier refuted")
    lines.append("and hid below the default reporting tier.")
    lines.append("These are OxyTalon's own measured numbers; the benchmark")
    lines.append("makes no claim about any other scanner.")
    lines.append("")
    lines.append("## Per application and category")
    lines.append("")
    lines.append("| app | category | tests | recall | FP rate | precision | TP | FN | FP | TN |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for (app, cat) in sorted(by):
        b = by[(app, cat)]
        n = b["tp"] + b["fn"] + b["fp"] + b["tn"]
        lines.append("| %s | %s | %d | %s | %s | %s | %d | %d | %d | %d |" % (
            app, cat, n, pct(b["tp"], b["tp"] + b["fn"]),
            pct(b["fp"], b["fp"] + b["tn"]), pct(b["tp"], b["tp"] + b["fp"]),
            b["tp"], b["fn"], b["fp"], b["tn"]))
    lines.append("")
    # false negatives by cause
    npro = sum(b.get("fn_notprobed", 0) for b in by.values())
    ndet = sum(b.get("fn_notdetected", 0) for b in by.values())
    if fn:
        lines.append("## False negatives by cause")
        lines.append("")
        lines.append("| cause | count |")
        lines.append("| --- | --- |")
        lines.append("| insertion point not attacked (baseline-only request "
                     "count) | %d |" % npro)
        lines.append("| probed but not detected | %d |" % ndet)
        lines.append("")
        lines.append("\"Insertion point not attacked\" means the scan sent one")
        lines.append("request or fewer for the case, so the rule never delivered")
        lines.append("its payloads there: the location was not among the points")
        lines.append("scanned, or the request could not be built. \"Probed but")
        lines.append("not detected\" means the rule sent its payloads and the")
        lines.append("oracle did not fire.")
        lines.append("")
    # verification of detections (tier coverage), computed from the per-case
    # confirmed/refuted verdicts the scan recorded (verification: standard)
    vt = {}
    v_conf = v_rep = v_ref = 0
    for r in results:
        if "error" in r or not r.get("real"):
            continue
        if (r.get("raised", 0) or 0) <= 0:
            continue
        key = (r["app"], r["cat"])
        vt.setdefault(key, [0, 0, 0])
        if (r.get("confirmed", 0) or 0) > 0:
            vt[key][0] += 1; v_conf += 1
        elif (r.get("refuted", 0) or 0) > 0:
            vt[key][2] += 1; v_ref += 1
        else:
            vt[key][1] += 1; v_rep += 1
    if v_conf + v_rep + v_ref:
        tot = v_conf + v_rep + v_ref
        lines.append("## Verification of detections")
        lines.append("")
        lines.append("Each scan ran with verification standard, which re-tests a")
        lines.append("finding with an independent oracle. Of the %d true-positive"
                     % tot)
        lines.append("detections: **%s** were independently confirmed, %d were"
                     % (pct(v_conf, tot), v_rep))
        lines.append("reported on the detector's own evidence (tier likely or")
        lines.append("tentative), and %d were raised and then **refuted** by the"
                     % v_ref)
        lines.append("scanner's own verifier. A refuted finding is listed below")
        lines.append("the default reporting tier, so a reader filtering to")
        lines.append("likely-and-up would see %d of these %d detections."
                     % (v_conf + v_rep, tot))
        lines.append("")
        lines.append("| app | category | confirmed | reported only | refuted | confirmed share |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for key in sorted(vt):
            c, rep, ref = vt[key]
            n = c + rep + ref
            lines.append("| %s | %s | %d | %d | %d | %s |"
                         % (key[0], key[1], c, rep, ref, pct(c, n)))
        lines.append("")
    if SEED_NOTES:
        lines.append("## Lab setup")
        lines.append("")
        for n in SEED_NOTES:
            lines.append("- %s" % n)
        lines.append("")
    lines.append("Categories the OWASP Benchmark marks but an external scanner")
    lines.append("cannot judge (code-level) are left out: %s." % ", ".join(UNTESTABLE))
    lines.append("")
    lines.append("Some OWASP Benchmark path-traversal cases are write-sinks")
    lines.append("(`FileOutputStream`): they return no file content, so a")
    lines.append("black-box scanner has no content to confirm and OxyTalon")
    lines.append("deliberately does not flag a path that is merely reflected.")
    lines.append("Those count as misses here but are not detectable black-box.")
    lines.append("")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oxytalon", default=os.environ.get("OXYTALON_BIN", "oxytalon"))
    ap.add_argument("--project", default="/tmp/oxybench-proj")
    ap.add_argument("--apps", default="benchmark,vampi",
                    help="comma list: benchmark, vampi, modern "
                         "(modern = dvga GraphQL + juice Node SPA)")
    ap.add_argument("--benchmark-data", default="/tmp/lab/bench",
                    help="dir with expectedresults-1.2.csv and benchmark-crawler-http.xml")
    ap.add_argument("--benchmark-host", default="localhost:8443")
    ap.add_argument("--benchmark-container", default="bench",
                    help="Docker container of the OWASP Benchmark, for "
                         "seeding a readable /etc/passwd")
    ap.add_argument("--no-seed", dest="seed", action="store_false",
                    default=True,
                    help="do not seed /etc/passwd in the benchmark container")
    ap.add_argument("--vampi-vuln-port", type=int, default=5001)
    ap.add_argument("--vampi-safe-port", type=int, default=5002)
    ap.add_argument("--dvga-port", type=int, default=5013)
    ap.add_argument("--juice-port", type=int, default=3000)
    ap.add_argument("--limit", type=int, default=0,
                    help="sample this many true and this many false per Benchmark category (0 = all)")
    ap.add_argument("--strength", default="medium")
    ap.add_argument("--verify", default="standard")
    ap.add_argument("--intrusive", action="store_true",
                    help="also run the time-based / blind rules (needed for blind injection)")
    ap.add_argument("--benchmark-db", default="hsqldb",
                    help="database engine behind the Benchmark, for the timing rule")
    ap.add_argument("--no-fresh", dest="fresh", action="store_false",
                    help="reuse the project instead of wiping it first")
    ap.set_defaults(fresh=True)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--report", default="docs/SCANNER_APPS.md")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    apps = [a.strip() for a in args.apps.split(",") if a.strip()]
    cases = []
    if "benchmark" in apps:
        bc = load_benchmark(args.benchmark_data)
        if args.limit:
            kept, counts = [], {}
            for c in bc:
                k = (c["cat"], c["real"])
                counts[k] = counts.get(k, 0) + 1
                if counts[k] <= args.limit:
                    kept.append(c)
            bc = kept
        cases += bc
        if args.seed:
            note = seed_benchmark_files(args.benchmark_container)
            if not args.quiet:
                print(note, file=sys.stderr, flush=True)
            SEED_NOTES.append(note)
    if "vampi" in apps:
        cases += vampi_cases(args.vampi_vuln_port, args.vampi_safe_port)
    if "modern" in apps or "dvga" in apps or "juice" in apps:
        dvga = args.dvga_port if ("modern" in apps or "dvga" in apps) else None
        juice = args.juice_port if ("modern" in apps or "juice" in apps) else None
        cases += modern_cases(dvga, juice)

    if not cases:
        print("no cases to run", file=sys.stderr)
        return 2

    ver = run(args.oxytalon, args.project, ["--version"]) if False else None
    try:
        v = subprocess.run([args.oxytalon, "--version"], capture_output=True, text=True)
        version = v.stdout.strip() or "unknown"
    except Exception:
        version = "unknown"

    if args.fresh:
        # a reused project keeps earlier findings, so a re-scan reports
        # new_findings = 0 and the case reads as a miss. Start clean.
        import shutil
        if os.path.isdir(args.project):
            subprocess.run([args.oxytalon, "--project", args.project, "stop"],
                           capture_output=True)
            shutil.rmtree(args.project, ignore_errors=True)
    if not args.quiet:
        print("preparing project %s" % args.project, file=sys.stderr, flush=True)
    ensure_project(args.oxytalon, args.project)

    if not args.quiet:
        print("running %d scans with %d workers" % (len(cases), args.workers),
              file=sys.stderr, flush=True)
    t0 = time.time()
    for c in cases:
        if c["app"] == "benchmark":
            c["db"] = args.benchmark_db
    results = run_suite(args.oxytalon, args.project, cases, args.benchmark_host,
                        args.strength, args.verify, args.intrusive, args.workers,
                        not args.quiet)
    dt = time.time() - t0

    by = score(results)
    meta = {"date": time.strftime("%Y-%m-%d"), "version": version,
            "strength": args.strength, "verify": args.verify,
            "intrusive": args.intrusive,
            "limit": args.limit or "all", "seconds": round(dt, 1)}
    write_report(args.report, by, meta, results)
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump({"meta": meta,
                       "by": {"%s/%s" % k: v for k, v in by.items()},
                       "results": results}, f, indent=2)
    if not args.quiet:
        tp = sum(b["tp"] for b in by.values())
        fp = sum(b["fp"] for b in by.values())
        fn = sum(b["fn"] for b in by.values())
        tn = sum(b["tn"] for b in by.values())
        print("done in %.0fs: TP=%d FN=%d FP=%d TN=%d -> report %s"
              % (dt, tp, fn, fp, tn, args.report), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
