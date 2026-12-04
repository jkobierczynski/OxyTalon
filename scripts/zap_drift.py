#!/usr/bin/env python3
# Adapted from brainproxy's scripts/zap_drift.py (Apache License 2.0); see NOTICE.
"""Report upstream changes to the ZAP passive rules OxyTalon has ported.

zap-sync.json lists, per ported rule, the upstream Java files it was ported from and
the Messages.properties key prefixes its texts come from, plus the data files we
embed. This script compares them between the pinned commits and upstream `main`:

  * rules whose upstream files changed since `commit` (with the commit subjects);
  * rules whose texts (Messages.properties keys) changed since `commit`;
  * rules gone from upstream;
  * new rule classes in the tracked add-ons that are neither ported nor skipped;
  * data files whose upstream copy differs from ours.

Usage:
  scripts/zap_drift.py [--repo CLONE] [--no-fetch] [--json] [--update-data]

Without --repo it makes a blobless clone of zap-extensions in a temporary directory.
--update-data copies the upstream data files over ours and moves `data_commit` to
upstream; it moves `commit` too when no rule code or text has drifted.

Exit code: 0 no drift, 10 drift found (report printed), anything else an error.
Python standard library only.
"""

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYNC = ROOT / "zap-sync.json"
# ZAP names every scan rule class *ScanRule; helpers (CspUtils, KnownVulnerabilities, ...) don't.
RULE_SUFFIX = "ScanRule"


def git(repo, *args, binary=False):
    out = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout
    return out if binary else out.decode("utf-8", "replace")


def show(repo, rev, path):
    """File contents at rev, or None when it doesn't exist there."""
    try:
        return git(repo, "show", f"{rev}:{path}", binary=True)
    except subprocess.CalledProcessError:
        return None


def properties(raw):
    """Parse a Java .properties file into {key: value} (enough for ZAP's Messages)."""
    out, pending = {}, ""
    for line in (raw or b"").decode("utf-8", "replace").splitlines():
        line = pending + line.lstrip()
        pending = ""
        if not line or line[0] in "#!":
            continue
        if re.search(r"(?<!\\)(\\\\)*\\$", line):
            pending = line[:-1]
            continue
        m = re.match(r"((?:\\.|[^=:\s\\])+)\s*[=:\s]\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2)
        else:
            out[line] = ""
    return out


def rule_classes(tree, java_dir):
    """Top-level rule classes in an add-on's Java package (subpackages hold helpers)."""
    base = java_dir.rstrip("/") + "/"
    names = []
    for path in tree:
        if path.startswith(base) and path.endswith(".java") and "/" not in path[len(base):]:
            cls = path[len(base):-5]
            if cls.endswith(RULE_SUFFIX) and not cls.startswith("Abstract"):
                names.append(cls)
    return names


def report(repo, sync, head):
    pinned = sync["commit"]
    tree = set(git(repo, "ls-tree", "-r", "--name-only", head).splitlines())
    out = {"pinned": pinned, "data_pinned": sync.get("data_commit", pinned), "upstream": head,
           "changed": [], "messages_changed": [], "removed": [], "unported": [],
           "missing_addons": [], "data_changed": []}

    messages = {}
    for name, addon in sync["addons"].items():
        messages[name] = (properties(show(repo, pinned, addon["messages"])),
                          properties(show(repo, head, addon["messages"])))

    for rule in sync["rules"]:
        ident = {"class": rule["class"], "plugin_id": rule["plugin_id"], "check": rule["check"], "ours": rule["ours"]}
        if rule["upstream"][0] not in tree:
            out["removed"].append({**ident, "upstream_path": rule["upstream"][0]})
            continue
        log = git(repo, "log", "--format=%h %s", f"{pinned}..{head}", "--", *rule["upstream"]).strip()
        if log:
            files = git(repo, "diff", "--name-only", pinned, head, "--", *rule["upstream"]).split()
            out["changed"].append({**ident, "files": files, "commits": log.splitlines()})
        old, new = messages[rule["addon"]]
        keys = sorted(k for k in set(old) | set(new)
                      if k.startswith(tuple(rule["messages"])) and old.get(k) != new.get(k))
        if keys:
            out["messages_changed"].append({**ident, "keys": keys})

    ported = {(r["addon"], r["class"]) for r in sync["rules"]}
    skipped = set(sync.get("skipped", {}))
    for name, addon in sync["addons"].items():
        classes = rule_classes(tree, addon["java"])
        if not classes:
            out["missing_addons"].append(name)
        for cls in classes:
            if (name, cls) not in ported and cls not in skipped:
                out["unported"].append({"addon": name, "class": cls, "status": addon.get("status", "")})

    for data in sync.get("data_files", []):
        upstream = show(repo, head, data["upstream"])
        ours = ROOT / data["ours"]
        if upstream is None or not ours.exists() or ours.read_bytes() != upstream:
            log = git(repo, "log", "--format=%h %s", f"{out['data_pinned']}..{head}", "--", data["upstream"]).strip()
            out["data_changed"].append({**data, "missing_upstream": upstream is None,
                                        "commits": log.splitlines() if log else []})
    return out


def code_drift(r):
    return bool(r["changed"] or r["messages_changed"] or r["removed"] or r["unported"] or r["missing_addons"])


def print_report(r):
    print(f"ZAP drift: pinned {r['pinned'][:12]} (data {r['data_pinned'][:12]}) -> upstream {r['upstream'][:12]}")
    for c in r["changed"]:
        print(f"\n## Changed upstream: {c['class']} ({c['plugin_id']}, check {c['check']})")
        print(f"  ours: {', '.join(c['ours'])}")
        for f in c["files"]:
            print(f"  file: {f}")
        for line in c["commits"]:
            print(f"  - {line}")
    for c in r["messages_changed"]:
        print(f"\n## Texts changed upstream: {c['class']} ({c['plugin_id']}, check {c['check']})")
        for k in c["keys"]:
            print(f"  - {k}")
    for c in r["removed"]:
        print(f"\n## Removed or renamed upstream: {c['class']} ({c['plugin_id']}, check {c['check']}): {c['upstream_path']}")
    for a in r["missing_addons"]:
        print(f"\n## Add-on not found upstream: {a}")
    if r["unported"]:
        print("\n## New upstream rules, neither ported nor skipped:")
        for u in r["unported"]:
            print(f"  - {u['addon']}/{u['class']} ({u['status']})")
    for d in r["data_changed"]:
        what = "removed upstream" if d["missing_upstream"] else "differs from upstream"
        print(f"\n## Data file {what}: {d['upstream']} -> {d['ours']}")
        for line in d["commits"]:
            print(f"  - {line}")
    if not code_drift(r) and not r["data_changed"]:
        print("No drift.")


def update_data(repo, sync, r):
    """Copy upstream data files over ours; move the pins. Returns the updated sync."""
    for d in r["data_changed"]:
        if d["missing_upstream"]:
            print(f"Not updated (gone upstream, remove it by hand): {d['ours']}", file=sys.stderr)
            continue
        (ROOT / d["ours"]).write_bytes(show(repo, r["upstream"], d["upstream"]))
        print(f"Updated {d['ours']}", file=sys.stderr)
    if not any(d["missing_upstream"] for d in r["data_changed"]):
        sync["data_commit"] = r["upstream"]
    if not code_drift(r):
        sync["commit"] = r["upstream"]
    SYNC.write_text(json.dumps(sync, indent=2, ensure_ascii=False) + "\n")
    return sync


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", help="existing zap-extensions clone (fetched first unless --no-fetch)")
    ap.add_argument("--no-fetch", action="store_true", help="use the clone's origin/<branch> as it is")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    ap.add_argument("--update-data", action="store_true",
                    help="copy upstream data files over ours and move the pins (see docs/RULE_UPDATES.md)")
    args = ap.parse_args()

    sync = json.loads(SYNC.read_text(encoding="utf-8"))
    branch = sync.get("branch", "main")
    tmp = None
    if args.repo:
        repo = pathlib.Path(args.repo)
        if not args.no_fetch:
            git(repo, "fetch", "--quiet", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}")
    else:
        tmp = tempfile.mkdtemp()
        repo = pathlib.Path(tmp) / "zap-extensions"
        subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout",
                        "--branch", branch, sync["repository"], str(repo)], check=True)
    try:
        head = git(repo, "rev-parse", f"origin/{branch}").strip()
        r = report(repo, sync, head)
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print_report(r)
        if args.update_data:
            update_data(repo, sync, r)
            drift = code_drift(r) or any(d["missing_upstream"] for d in r["data_changed"])
        else:
            drift = code_drift(r) or bool(r["data_changed"])
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(10 if drift else 0)


if __name__ == "__main__":
    main()
