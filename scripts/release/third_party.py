#!/usr/bin/env python3
"""Write THIRD-PARTY-LICENSES.txt for the release binaries.

    python3 scripts/release/third_party.py OUT PACKAGE=TARGET [PACKAGE=TARGET ...]

Walks the normal (linked) dependencies of each workspace PACKAGE as resolved
for TARGET (`cargo metadata --filter-platform`), and writes each crate's name,
version, licence expression and repository, followed by the licence and notice
files it ships (LICENSE*, LICENCE*, COPYING*, NOTICE*, COPYRIGHT*, UNLICENSE*).
Identical texts are printed once and referred to afterwards. Standard library
only; used by .github/workflows/release.yml.
"""

import hashlib
import os
import sys

sys.dont_write_bytecode = True  # no scripts/release/__pycache__
import deps  # noqa: E402

PREFIXES = ("license", "licence", "copying", "notice", "copyright", "unlicense")


def main():
    out, specs = sys.argv[1], sys.argv[2:]
    if not specs:
        sys.exit(__doc__)
    packages, members, linked = deps.linked(specs)

    third = sorted(
        # A crate without a source is from this repository (extensions/).
        (packages[i] for i in linked if i not in members and packages[i]["source"]),
        key=lambda p: (p["name"], p["version"]),
    )
    seen = {}
    lines = [
        "Third-party software in the OxyTalon release binaries",
        "",
        "OxyTalon itself is licensed under MIT OR Apache-2.0. The binaries also",
        f"contain the following {len(third)} crates, under their own licences.",
        "",
    ]
    for p in third:
        label = f"{p['name']} {p['version']}"
        lines += ["=" * 78, label, f"License: {p.get('license') or p.get('license_file') or 'unknown'}"]
        if p.get("repository"):
            lines.append(f"Repository: {p['repository']}")
        root = os.path.dirname(p["manifest_path"])
        # C code that a crate carries has a licence file of its own.
        places = ["", "sqlite3mc"] if p["name"] in deps.COMPILED_IN else [""]
        files = [
            os.path.join(d, f)
            for d in places
            for f in sorted(os.listdir(os.path.join(root, d)))
            if f.lower().startswith(PREFIXES) and os.path.isfile(os.path.join(root, d, f))
        ]
        if not files:
            lines.append("(no licence file in the crate; see its licence expression above)")
        for f in files:
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                text = fh.read().strip()
            digest = hashlib.sha256(text.encode()).hexdigest()
            if digest in seen:
                lines += ["", f"--- {f}: same text as {seen[digest]}"]
            else:
                seen[digest] = f"{label} ({f})"
                lines += ["", f"--- {f}", "", text]
        lines.append("")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"{out}: {len(third)} crates")


if __name__ == "__main__":
    main()
