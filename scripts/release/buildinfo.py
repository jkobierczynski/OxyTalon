#!/usr/bin/env python3
"""Record what a release was built from and with, and compare two builds.

    buildinfo.py record OUT VERSION PLATFORM ARCHIVE BINARY...
    buildinfo.py merge OUT RECORD...
    buildinfo.py compare RELEASED REBUILT...

`record` writes one platform's record: the commit, the tools and the SHA-256
of the binaries and the archive, before any code signing, and of each file in
the archive without its code signature (programs.py). `merge` puts the
records together as the release's BUILDINFO.json. `compare` holds the records
of a rebuild against that file and prints a Markdown table; it exits with 1
when a build differs although the tools were the same, and with 0 when all is
equal or other tools explain the difference (it says so). Standard library
only.
"""

import hashlib
import json
import os
import pathlib
import platform
import subprocess
import sys
import zlib

import programs


def output(*command):
    """First lines of a tool's version, or None when there is no such tool."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return done.stdout.strip() or done.stderr.strip() or None


def tools():
    """Everything besides the sources that can change the bytes."""
    found = {
        "rustc": output("rustc", "-vV"),
        "runner_image": " ".join(
            filter(None, (os.environ.get("ImageOS"), os.environ.get("ImageVersion")))
        ),
        "python": platform.python_version(),
        "zlib": zlib.ZLIB_RUNTIME_VERSION,
    }
    if sys.platform == "win32":
        # Set by the workflow: which MSVC linker and libraries were used.
        found["msvc"] = os.environ.get("MSVC_VERSION")
    elif sys.platform == "darwin":
        found["xcode"] = output("xcodebuild", "-version")
        found["sdk"] = output("xcrun", "--show-sdk-version")
        found["cc"] = output("cc", "--version")
    else:
        found["cc"] = (output("cc", "--version") or "").splitlines()[:1]
        found["ld"] = (output("ld", "--version") or "").splitlines()[:1]
        found["musl"] = output("dpkg-query", "-W", "-f", "${Version}", "musl-dev")
        found["libc"] = output("dpkg-query", "-W", "-f", "${Version}\n", "libc6-dev")
    return {k: v for k, v in found.items() if v}


def sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def record(version, target, archive, binaries):
    commit = output("git", "rev-parse", "HEAD")
    contents = programs.contents(archive)
    for b in binaries:
        if programs.digest(pathlib.Path(b).read_bytes()) not in contents.values():
            sys.exit(f"{b} is not in {archive}")
    return {
        "version": version,
        "platform": target,
        "commit": commit,
        "source_date_epoch": int(os.environ["SOURCE_DATE_EPOCH"]),
        "tools": tools(),
        "binaries": {pathlib.Path(b).name: sha256(b) for b in binaries},
        "archive": {"name": pathlib.Path(archive).name, "sha256": sha256(archive)},
        "contents": contents,
    }


def differences(old, new):
    """(status, details) for one platform: same, tools or DIFFERENT."""
    if old["commit"] != new["commit"]:
        return "DIFFERENT", [f"built from {new['commit']}, not {old['commit']}"]
    parts = [n for n, digest in old["binaries"].items() if new["binaries"].get(n) != digest]
    if old["archive"]["sha256"] != new["archive"]["sha256"]:
        parts.append("the archive")
    if not parts:
        return "same", []
    names = sorted(set(old["tools"]) | set(new["tools"]))
    other = [n for n in names if old["tools"].get(n) != new["tools"].get(n)]
    details = ["other bytes: " + ", ".join(parts)]
    if other:
        return "tools", details + ["other tools: " + ", ".join(other)]
    return "DIFFERENT", details + ["with the same tools"]


WORDS = {
    "same": "Identical",
    "tools": "Not comparable: the build tools have changed since",
    "DIFFERENT": "**Different**",
}


def compare(released, rebuilt):
    """The report and whether it is free of unexplained differences."""
    lines, good, seen = ["| Platform | Rebuild | |", "| --- | --- | --- |"], True, set()
    for new in sorted(rebuilt, key=lambda r: r["platform"]):
        name = new["platform"]
        seen.add(name)
        old = next((r for r in released if r["platform"] == name), None)
        status, details = (
            differences(old, new) if old else ("DIFFERENT", ["the release has no such platform"])
        )
        good &= status != "DIFFERENT"
        lines.append(f"| {name} | {WORDS[status]} | {'; '.join(details)} |")
    for old in released:
        if old["platform"] not in seen:
            good = False
            lines.append(f"| {old['platform']} | **Not rebuilt** | |")
    return "\n".join(lines) + "\n", good


def load(path):
    return json.loads(pathlib.Path(path).read_text("utf-8"))


def save(path, value):
    text = json.dumps(value, indent=1, sort_keys=True) + "\n"
    pathlib.Path(path).write_bytes(text.encode())


def main():
    match sys.argv[1:]:
        case ["record", out, version, target, archive, *binaries] if binaries:
            save(out, record(version, target, archive, binaries))
        case ["merge", out, *records] if records:
            builds = sorted(map(load, records), key=lambda r: r["platform"])
            if len({b["commit"] for b in builds}) != 1:
                sys.exit("the builds are not all from one commit")
            save(out, {"format": 1, "builds": builds})
        case ["compare", released, *rebuilt] if rebuilt:
            report, good = compare(load(released)["builds"], list(map(load, rebuilt)))
            print(report, end="")
            sys.exit(0 if good else 1)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
