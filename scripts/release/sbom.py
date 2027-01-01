#!/usr/bin/env python3
"""Write a CycloneDX 1.6 SBOM (JSON) for one release archive.

    python3 scripts/release/sbom.py OUT VERSION PLATFORM COMMIT PACKAGE=TARGET [...]

Lists every crate linked into the binaries of the archive (the walk
third_party.py makes too) with its version, package URL, licence and the
checksum Cargo.lock pins, what depends on what, and what is in the binaries
without being a crate of its own: the Rust standard library, the SQLite that
sqlite3mc-src brings, and the rule data taken from ZAP. Build and test
dependencies are left out.

The same commit gives the same file: the date is SOURCE_DATE_EPOCH and the
serial number is derived from the name, version and commit. Standard library
only (Python 3.9+).
"""

import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import uuid
from urllib.parse import quote

sys.dont_write_bytecode = True  # no scripts/release/__pycache__
import deps  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
REPO = "https://github.com/jkobierczynski/OxyTalon"


def lock_checksums(text):
    """(name, version) to SHA-256, from Cargo.lock (always written this way)."""
    found = {}
    for block in text.split("[[package]]")[1:]:
        field = dict(re.findall(r'^(name|version|checksum) = "([^"]+)"$', block, re.M))
        if "checksum" in field:
            found[field["name"], field["version"]] = field["checksum"]
    return found


def licence(package):
    """CycloneDX `licenses` for a crate."""
    expression = package.get("license")
    if expression:
        # Older crates write "MIT/Apache-2.0", which SPDX does not know.
        return [{"expression": re.sub(r"\s*/\s*", " OR ", expression)}]
    if package.get("license_file"):
        return [{"license": {"name": f"see {package['license_file']} in the crate"}}]
    return []


def component(package, checksums, commit):
    """The component for a package; its `bom-ref` is its package URL."""
    name, version = package["name"], package["version"]
    entry = {"type": "library"}
    if package["source"]:
        purl = f"pkg:cargo/{quote(name)}@{quote(version, safe='')}"
        checksum = checksums.get((name, version))
        if checksum:
            entry["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        repository = package.get("repository")
        if repository and repository.startswith("https://"):
            entry["externalReferences"] = [{"type": "vcs", "url": repository}]
    else:
        # A crate of this repository: no registry has it.
        path = pathlib.Path(package["manifest_path"]).parent.relative_to(ROOT).as_posix()
        purl = f"pkg:github/jkobierczynski/oxytalon@{commit}#{path}"
    entry.update({"bom-ref": purl, "name": name, "version": version, "purl": purl})
    if licence(package):
        entry["licenses"] = licence(package)
    return entry


def sqlite(package):
    """The SQLite inside sqlite3mc-src, which has a version of its own."""
    header = pathlib.Path(package["manifest_path"]).parent / "sqlite3mc" / "sqlite3mc_amalgamation.h"
    version = re.search(r'^#define SQLITE_VERSION\s+"([\d.]+)"', header.read_text("utf-8"), re.M)[1]
    purl = f"pkg:generic/sqlite@{version}"
    return {
        "type": "library",
        "bom-ref": purl,
        "name": "sqlite",
        "version": version,
        "purl": purl,
        "cpe": f"cpe:2.3:a:sqlite:sqlite:{version}:*:*:*:*:*:*:*",
        "licenses": [{"license": {"name": "Public domain"}}],
    }


def standard_library():
    text = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    version = re.search(r"^release: (\S+)$", text, re.M)[1]
    purl = f"pkg:generic/rust-std@{version}"
    return {
        "type": "library",
        "bom-ref": purl,
        "name": "rust-std",
        "version": version,
        "purl": purl,
        "description": "The Rust standard library (with musl libc in the static Linux binary)",
        "licenses": [{"expression": "MIT OR Apache-2.0"}],
    }


def rule_data():
    """ZAP's rule data and the Retire.js database, embedded unchanged."""
    commit = json.loads((ROOT / "zap-sync.json").read_text("utf-8"))["data_commit"]
    purl = f"pkg:github/zaproxy/zap-extensions@{commit}"
    return {
        "type": "data",
        "bom-ref": purl,
        "name": "zap-extensions rule data",
        "version": commit,
        "purl": purl,
        "description": "Pattern lists, advisory lists and the Retire.js database (zap-sync.json)",
        "licenses": [{"expression": "Apache-2.0"}],
    }


def build(version, platform, commit, epoch, specs):
    packages, _, edges = deps.linked(specs)
    checksums = lock_checksums((ROOT / "Cargo.lock").read_text("utf-8"))
    components = {i: component(packages[i], checksums, commit) for i in edges}
    ref = {i: c["bom-ref"] for i, c in components.items()}
    graph = {ref[i]: {ref[d] for d in to} for i, to in edges.items()}
    listed = list(components.values())

    std, data = standard_library(), rule_data()
    listed += [std, data]
    for i in edges:
        if packages[i]["name"] == "sqlite3mc-src":
            bundled = sqlite(packages[i])
            listed.append(bundled)
            graph[ref[i]].add(bundled["bom-ref"])
        if packages[i]["name"] == "oxytalon-scan":
            graph[ref[i]].add(data["bom-ref"])

    names = [s.split("=", 1)[0] for s in specs]
    product = {
        "type": "application",
        "bom-ref": f"oxytalon-{version}-{platform}",
        "name": "OxyTalon",
        "version": version,
        "description": f"Release archive for {platform}: {', '.join(names)}",
        "purl": f"pkg:github/jkobierczynski/oxytalon@{commit}",
        "licenses": [{"expression": "MIT OR Apache-2.0"}],
        "externalReferences": [{"type": "vcs", "url": REPO}],
        "properties": [
            {"name": "oxytalon:commit", "value": commit},
            *({"name": "oxytalon:target", "value": s} for s in specs),
        ],
    }
    roots = {ref[i] for i in edges if packages[i]["name"] in names and not packages[i]["source"]}
    graph[product["bom-ref"]] = roots | {std["bom-ref"]}
    for entry in listed:
        graph.setdefault(entry["bom-ref"], set())

    moment = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"{REPO}/{version}/{platform}/{commit}")
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "scripts/release/sbom.py"}]},
            "component": product,
        },
        "components": sorted(listed, key=lambda c: c["bom-ref"]),
        "dependencies": [
            {"ref": r, **({"dependsOn": sorted(to)} if to else {})}
            for r, to in sorted(graph.items())
        ],
    }


def main():
    if len(sys.argv) < 6:
        sys.exit(__doc__)
    out, version, platform, commit, *specs = sys.argv[1:]
    bom = build(version, platform, commit, int(os.environ["SOURCE_DATE_EPOCH"]), specs)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(bom, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"{out}: {len(bom['components'])} components")


if __name__ == "__main__":
    main()
