"""The crates linked into a release binary, from `cargo metadata`.

Shared by third_party.py (licence texts) and sbom.py. Standard library only.
"""

import json
import subprocess

# Crates whose C code a build script compiles into the program: build
# dependencies, and in the binary all the same.
COMPILED_IN = {"sqlite3mc-src"}


def metadata(target):
    """`cargo metadata` as resolved for one target."""
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        check=True,
        capture_output=True,
    ).stdout
    return json.loads(out)


def linked(specs):
    """Walk the normal dependencies of each `PACKAGE=TARGET`.

    Build and development dependencies are not in the binary and left out,
    except COMPILED_IN. Returns (packages by id, workspace member ids, edges),
    where edges maps every linked package id to the ids it depends on.
    """
    packages, members, edges = {}, set(), {}
    for spec in specs:
        root_name, target = spec.split("=", 1)
        meta = metadata(target)
        members.update(meta["workspace_members"])
        for p in meta["packages"]:
            packages[p["id"]] = p
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        stack = [i for i in meta["workspace_members"] if packages[i]["name"] == root_name]
        if not stack:
            raise SystemExit(f"no workspace package {root_name}")
        # Per target: a crate two binaries share can have other dependencies
        # on each target.
        seen = set()
        while stack:
            pid = stack.pop()
            if pid in seen:
                continue
            seen.add(pid)
            deps = {
                d["pkg"]
                for d in nodes[pid]["deps"]
                if any(k["kind"] is None for k in d["dep_kinds"])
                or packages[d["pkg"]]["name"] in COMPILED_IN
            }
            edges.setdefault(pid, set()).update(deps)
            stack.extend(deps)
    return packages, members, edges
