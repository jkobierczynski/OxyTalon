#!/usr/bin/env python3
"""Builds the vulnerability data that ships with OxyTalon
(crates/vuln/data/baseline.json.gz) from OSV's bulk exports and the data files the
passive scanner already carries, or the data files of a feed.

    python3 -I scripts/vuln_baseline.py CACHE_DIR [--date YYYY-MM-DD] [--feed DIR]

With --feed the baseline is left alone. DIR gets feed.json and in data/ one file
per ecosystem and the fingerprint rules; a file whose advisories did not change
stays as it is, so that nobody downloads it again. `oxytalon vuln feed sign DIR`
makes a feed of it (extensions/vuln-feed-template).

CACHE_DIR gets the exports (npm.zip and friends, about 400 MB); a file already
there is not fetched again. Every live npm and Packagist advisory is kept, since
lock files and source maps name any package; of the other ecosystems only the
packages in crates/vuln/data/fingerprints.json. Malicious-package notices,
withdrawn records, ranges of git commits, long descriptions and links are left
out. Standard library only.

What is kept (also written into the file, which NOTICE refers to):
- GitHub's advisories, through OSV: CC-BY 4.0
- PyPA's advisories, through OSV: CC-BY 4.0
- Bitnami's vulnerability database, through OSV: Apache-2.0
- Apache httpd, nginx and PHP advisories as ZAP collects them, and Retire.js's
  repository: Apache-2.0 (crates/scan/data)
Records of other databases are left out, so that no other licence comes in.
"""

import datetime
import gzip
import json
import pathlib
import re
import sys
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
FINGERPRINTS = ROOT / "crates/vuln/data/fingerprints.json"
SCAN_DATA = ROOT / "crates/scan/data"
OUT = ROOT / "crates/vuln/data/baseline.json.gz"
EXPORT = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"
# Package URL type to OSV's name, and whether every package is kept.
ECOSYSTEMS = {
    "npm": ("npm", True),
    "composer": ("Packagist", True),
    "pypi": ("PyPI", False),
    "gem": ("RubyGems", False),
    "maven": ("Maven", False),
    "nuget": ("NuGet", False),
    "bitnami": ("Bitnami", False),
}
KEPT = ("GHSA-", "PYSEC-", "BIT-")
MAX_TITLE = 160
MAX_RECORD = 32 << 20
FEED_NAME = "OxyTalon vulnerability data"
GITHUB = "GitHub Advisory Database (CC-BY 4.0), through OSV.dev; shortened"
PYPA = "PyPA Advisory Database (CC-BY 4.0), through OSV.dev; shortened"
BITNAMI = "Bitnami Vulnerability Database (Apache-2.0), through OSV.dev; shortened"
ZAP = "Apache HTTP Server, nginx and PHP advisories as collected by ZAP (Apache-2.0)"
RETIRE = "Retire.js repository (Apache-2.0)"
# Those of an advisory's own database; anything else is only "database".
SCORE_SOURCE = {"GHSA": "github"}


def clean(text):
    """One line of plain text: Markdown headings and control characters out."""
    text = re.sub(r"(?m)^\s*#+\s.*$", " ", text) if text.lstrip().startswith("#") else text
    text = "".join(c if c.isprintable() else " " for c in text)
    text = re.sub(r"\s+", " ", text.replace("`", "")).strip()
    if len(text) <= MAX_TITLE:
        return text
    return text[:MAX_TITLE].rsplit(" ", 1)[0].rstrip(".,;:") + "…"


def normalize(kind, name):
    if kind == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name if kind in ("npm", "maven", "gem") else name.lower()


def purl(kind, name):
    path = name.replace(":", "/", 1) if kind == "maven" else name
    return f"pkg:{kind}/" + "/".join(urllib.parse.quote(p, safe=":~") for p in path.split("/"))


def fingerprinted():
    """The packages the fingerprint rules name, by package URL type."""
    doc = json.loads(FINGERPRINTS.read_text())
    out = {kind: set() for kind in ECOSYSTEMS}
    for url in [p["package"] for p in doc["products"] if p.get("package")] + list(doc["libraries"]):
        kind, name = url.removeprefix("pkg:").split("/", 1)
        name = urllib.parse.unquote(name)
        out[kind].add(normalize(kind, name.replace("/", ":", 1) if kind == "maven" else name))
    return out, doc["libraries"]


def fetch(cache, name):
    path = cache / f"{name}.zip"
    if not path.exists():
        part = path.with_suffix(".part")
        request = urllib.request.Request(EXPORT.format(name), headers={"User-Agent": "oxytalon-baseline"})
        with urllib.request.urlopen(request, timeout=120) as r, part.open("wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
        part.rename(path)
    return zipfile.ZipFile(path)


def cwe_numbers(ids):
    found = (re.fullmatch(r"CWE-(\d{1,6})", str(i)) for i in ids or [])
    return sorted({int(m[1]) for m in found if m})


def ranges_of(affected):
    out = []
    for r in affected.get("ranges", []):
        events = [e for e in r.get("events", []) if len(e) == 1]
        if r.get("type") in ("SEMVER", "ECOSYSTEM") and events:
            out.append({"events": events})
    return out


def from_osv(record, kind, wanted):
    """The advisory for the packages wanted, or None."""
    system, every = ECOSYSTEMS[kind]
    affected = []
    scores = list(record.get("severity", []))
    for a in record.get("affected", []):
        package = a.get("package", {})
        if package.get("ecosystem", "") != system:
            continue
        name = normalize(kind, package.get("name", ""))
        if not every and name not in wanted[kind]:
            continue
        ranges = ranges_of(a)
        entry = {"package": purl(kind, name)}
        if ranges:
            entry["ranges"] = ranges
        elif a.get("versions"):
            entry["versions"] = a["versions"]
        else:
            continue
        affected.append(entry)
        scores += a.get("severity", []) + (a.get("database_specific") or {}).get("severity", [])
    if not affected:
        return None
    out = {
        "id": record["id"],
        "title": clean(record.get("summary") or record.get("details") or record["id"]) or record["id"],
        "affected": affected,
    }
    if aliases := sorted(set(record.get("aliases", [])) - {record["id"]}):
        out["aliases"] = aliases
    if cwe := cwe_numbers((record.get("database_specific") or {}).get("cwe_ids")):
        out["cwe"] = cwe
    source = SCORE_SOURCE.get(record["id"].split("-")[0], "database")
    vectors = dict.fromkeys(s["score"] for s in scores if isinstance(s, dict) and "score" in s)
    if vectors:
        out["scores"] = [{"source": source, "vector": v} for v in vectors]
    return out


def osv(cache, wanted):
    merged = {}
    for kind, (system, _) in ECOSYSTEMS.items():
        archive = fetch(cache, system)
        for info in archive.infolist():
            if not info.filename.startswith(KEPT) or info.file_size > MAX_RECORD:
                continue
            record = json.loads(archive.read(info))
            if record.get("withdrawn"):
                continue
            advisory = from_osv(record, kind, wanted)
            if advisory is None:
                continue
            known = merged.setdefault(advisory["id"], advisory)
            # One record can name packages of several ecosystems.
            if known is not advisory:
                known["affected"] += advisory["affected"]
    return list(merged.values())


def vendor():
    """Apache httpd's, nginx's and PHP's own lists. Ranges their collector
    only assumed are left out."""
    out = []
    for name in ("apache", "nginx", "php"):
        doc = json.loads((SCAN_DATA / f"{name}-known-vulnerabilities.json").read_text())
        for v in doc["vulnerabilities"]:
            ranges = [
                {"events": [{"introduced": r["introduced"]}] + ([{"fixed": r["fixed"]}] if r.get("fixed") else [])}
                for r in v["affected"]
                if not r.get("assumed")
            ]
            if not ranges:
                continue
            aliases = sorted({v["cve"], *([v["ghsa"]] if v.get("ghsa") else [])})
            out.append({
                "id": f"{name}:{v['cve']}",
                "title": clean(v["name"]),
                "affected": [{"package": f"pkg:bitnami/{name}", "ranges": ranges}],
                "aliases": aliases,
            })
    return out


def retire(libraries, known):
    """What Retire.js knows of a package and OSV does not."""
    packages = {n.lower(): p for p, names in libraries.items() for n in names}
    ids = {}
    for a in known:
        for entry in a["affected"]:
            ids.setdefault(entry["package"], set()).update([a["id"], *a.get("aliases", [])])
    doc = json.loads((SCAN_DATA / "jsrepository.json").read_text())
    out = {}
    for component, body in doc.items():
        package = packages.get(component.lower()) or packages.get(body.get("npmname", "").lower())
        if package is None:
            continue
        for number, v in enumerate(body.get("vulnerabilities", []), 1):
            names = v.get("identifiers", {})
            own = sorted({*names.get("CVE", []), *([names["githubID"]] if names.get("githubID") else [])})
            own = [i for i in own if re.fullmatch(r"[A-Za-z0-9-]{4,40}", i)]
            if ids.get(package, set()) & set(own):
                continue
            # "End of life" is no vulnerability.
            if 1104 in cwe_numbers(v.get("cwe")):
                continue
            key = f"retire:{component}:{own[0] if own else number}".replace(" ", "-")
            events = [{"introduced": v.get("atOrAbove") or "0"}]
            if v.get("below"):
                events.append({"fixed": v["below"]})
            a = out.setdefault(key, {
                "id": key,
                "title": clean(names.get("summary") or f"Known vulnerability in {component}"),
                "affected": [{"package": package, "ranges": []}],
                **({"aliases": own} if own else {}),
                **({"cwe": c} if (c := cwe_numbers(v.get("cwe"))) else {}),
            })
            a["affected"][0]["ranges"].append({"events": events})
    return list(out.values())


def document(date, sources, advisories):
    """The data file: one advisory a line, so that two builds can be compared
    (zcat | diff)."""
    lines = [json.dumps(a, ensure_ascii=False, separators=(",", ":")) for a in advisories]
    body = json.dumps({"format": 1, "date": date, "sources": sources}, ensure_ascii=False)[:-1]
    return f'{body}, "advisories": [\n' + ",\n".join(lines) + "\n]}\n"


def pack(text):
    # The same text always gives the same file.
    return gzip.compress(text.encode(), 9, mtime=0)


def write_feed(out, date, advisories):
    data = out / "data"
    data.mkdir(parents=True, exist_ok=True)
    for kind in ECOSYSTEMS:
        own = []
        for a in advisories:
            affected = [e for e in a["affected"] if e["package"].startswith(f"pkg:{kind}/")]
            if affected:
                own.append({**a, "affected": affected})
        sources = {"npm": [GITHUB, RETIRE], "pypi": [GITHUB, PYPA], "bitnami": [BITNAMI, ZAP]}.get(kind, [GITHUB])
        path = data / f"{kind}.json.gz"
        if path.exists():
            old = json.loads(gzip.decompress(path.read_bytes()))
            if old["advisories"] == own and old["sources"] == sources:
                print(f"{kind}: {len(own)} advisories, unchanged")
                continue
        path.write_bytes(pack(document(date, sources, own)))
        print(f"{kind}: {len(own)} advisories, {path.stat().st_size} bytes")
    (data / "fingerprints.json.gz").write_bytes(pack(FINGERPRINTS.read_text(encoding="utf-8")))
    (out / "feed.json").write_text(json.dumps({"name": FEED_NAME, "date": date}) + "\n")


def option(args, name):
    if name not in args:
        return None
    at = args.index(name)
    if at + 1 == len(args):
        sys.exit(__doc__)
    value = args[at + 1]
    del args[at:at + 2]
    return value


def main():
    args = sys.argv[1:]
    date = option(args, "--date") or datetime.date.today().isoformat()
    feed = option(args, "--feed")
    if len(args) != 1:
        sys.exit(__doc__)
    cache = pathlib.Path(args[0])
    cache.mkdir(parents=True, exist_ok=True)
    wanted, libraries = fingerprinted()
    first = vendor()
    rest = osv(cache, wanted)
    advisories = first + sorted(rest, key=lambda a: a["id"])
    advisories += sorted(retire(libraries, advisories), key=lambda a: a["id"])
    if feed is not None:
        write_feed(pathlib.Path(feed), date, advisories)
        return
    text = document(date, [GITHUB, PYPA, BITNAMI, ZAP, RETIRE], advisories)
    OUT.write_bytes(pack(text))
    print(f"{len(advisories)} advisories, {len(text.encode())} bytes ({OUT.stat().st_size} compressed): {len(first)} vendor, {len(rest)} OSV, "
          f"{len(advisories) - len(first) - len(rest)} Retire.js")


if __name__ == "__main__":
    main()
