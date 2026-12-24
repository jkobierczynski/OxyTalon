#!/usr/bin/env python3
"""Fetches real library builds from the npm registry and writes the excerpts the
fingerprint quality test reads (crates/scan/tests/fingerprints/libraries.json).

    python3 -I scripts/fingerprint_corpus.py CACHE_DIR [--full DIR]

An excerpt is the head of a file plus a window around every place where the
package's own version number stands. The version comes from the package, not from
OxyTalon's patterns, so a file the patterns miss stays in the corpus as a miss.
`--full DIR` also writes the whole files, for
`OXYTALON_FINGERPRINT_FILES=DIR cargo test -p oxytalon-scan --test fingerprint_quality -- --ignored`.

Only packages whose own metadata names a permissive licence are used; each entry
keeps the licence and the copyright line. Standard library only.
"""

import io
import json
import pathlib
import re
import sys
import tarfile
import urllib.request

REGISTRY = "https://registry.npmjs.org/"
OUT = pathlib.Path(__file__).resolve().parent.parent / "crates/scan/tests/fingerprints/libraries.json"
PERMISSIVE = re.compile(r"\b(MIT|Apache-2\.0|BSD-[23]-Clause|ISC|0BSD)\b")
HEAD, BEFORE, AFTER, MAX_WINDOWS = 500, 120, 420, 4
MAX_TARBALL, MAX_UNPACKED = 80 << 20, 60 << 20

# Package: the builds a page loads, tried in order (at most two are kept). An
# empty list takes what the package names for CDNs, and its minified twin.
PACKAGES = {
    "jquery": ["dist/jquery.min.js", "dist/jquery.slim.min.js", "dist/jquery.js"],
    "jquery-migrate": ["dist/jquery-migrate.min.js", "dist/jquery-migrate.js"],
    "jquery-validation": ["dist/jquery.validate.min.js", "dist/jquery.validate.js"],
    "jquery-ui": ["dist/jquery-ui.min.js", "ui/widgets/dialog.js", "ui/dialog.js", "dialog.js"],
    "jquery-ui-dist": ["jquery-ui.min.js", "jquery-ui.js"],
    "jquery.terminal": [],
    "tableexport.jquery.plugin": ["tableExport.min.js", "tableExport.js"],
    "jplayer": ["dist/jplayer/jquery.jplayer.min.js", "dist/jplayer/jquery.jplayer.js"],
    "knockout": ["build/output/knockout-latest.js", "build/output/knockout-latest.debug.js"],
    "dojo": ["dojo.js", "_base/kernel.js"],
    "angular": ["angular.min.js", "angular.js"],
    "@angular/core": ["bundles/core.umd.min.js", "bundles/core.umd.js", "fesm2022/core.mjs"],
    "backbone": ["backbone-min.js", "backbone.js"],
    "mustache": ["mustache.min.js", "mustache.js"],
    "handlebars": ["dist/handlebars.min.js", "dist/handlebars.runtime.min.js"],
    "ember-source": ["dist/ember.prod.js", "dist/ember.debug.js"],
    "dompurify": ["dist/purify.min.js", "dist/purify.js"],
    "react": ["umd/react.production.min.js", "umd/react.development.js", "cjs/react.production.js", "dist/react.min.js"],
    "react-dom": ["umd/react-dom.production.min.js", "umd/react-dom.development.js",
                  "cjs/react-dom-client.production.js", "dist/react-dom.min.js"],
    "moment": ["min/moment.min.js", "moment.js"],
    "underscore": ["underscore-umd-min.js", "underscore-min.js", "underscore.js"],
    "bootstrap": ["dist/js/bootstrap.min.js", "dist/js/bootstrap.bundle.min.js"],
    "bootstrap-select": ["dist/js/bootstrap-select.min.js", "dist/js/bootstrap-select.js"],
    "vue": ["dist/vue.global.prod.js", "dist/vue.min.js", "dist/vue.runtime.min.js", "dist/vue.runtime.global.prod.js"],
    "axios": ["dist/axios.min.js", "dist/axios.js"],
    "markdown-it": ["dist/markdown-it.min.js", "dist/markdown-it.js"],
    "jszip": ["dist/jszip.min.js", "dist/jszip.js"],
    "alasql": ["dist/alasql.min.js", "dist/alasql.js"],
    "datatables.net": ["js/jquery.dataTables.min.js", "js/dataTables.min.js", "js/jquery.dataTables.js", "js/dataTables.js"],
    "next": ["dist/client/index.js", "dist/client/app-bootstrap.js"],
    "chart.js": ["dist/Chart.min.js", "dist/chart.umd.js", "dist/chart.umd.min.js", "dist/chart.min.js"],
    "select2": ["dist/js/select2.min.js", "dist/js/select2.full.min.js"],
    "blueimp-file-upload": ["js/jquery.fileupload.js"],
    "c3": ["c3.min.js", "c3.js"],
    "lodash": ["lodash.min.js", "lodash.js", "index.js"],
    "mathjax": ["MathJax.js", "es5/tex-mml-chtml.js", "tex-mml-chtml.js"],
    "pdfjs-dist": ["build/pdf.min.js", "build/pdf.min.mjs", "build/pdf.js", "build/pdf.mjs"],
    "pdfobject": ["pdfobject.min.js", "pdfobject.js"],
    "three": ["build/three.min.js", "build/three.module.min.js", "build/three.core.min.js", "build/three.module.js"],
    "@highlightjs/cdn-assets": ["highlight.min.js"],
    "marked": ["marked.min.js", "lib/marked.umd.js", "lib/marked.js"],
    "alpinejs": ["dist/cdn.min.js", "dist/alpine.js"],
    "echarts": ["dist/echarts.min.js", "dist/echarts.common.min.js"],
    "zrender": ["dist/zrender.min.js", "dist/zrender.js"],
    "d3": ["dist/d3.min.js", "build/d3.min.js", "d3.min.js"],
    "video.js": ["dist/video.min.js", "dist/video.js"],
    "quill": ["dist/quill.min.js", "dist/quill.js"],
    "swiper": ["swiper-bundle.min.js", "dist/js/swiper.min.js", "swiper.min.js"],
    "protobufjs": ["dist/protobuf.min.js", "dist/light/protobuf.min.js"],
    "es-toolkit": ["dist/browser.global.js"],
    "popper.js": ["dist/umd/popper.min.js", "dist/umd/popper.js"],
    "@popperjs/core": ["dist/umd/popper.min.js", "dist/umd/popper.js"],
    "htmx.org": ["dist/htmx.min.js"],
    "core-js": ["client/core.min.js", "client/shim.min.js"],
    "socket.io-client": ["dist/socket.io.min.js", "dist/socket.io.js", "socket.io.js"],
    "leaflet": ["dist/leaflet.js"],
    "sweetalert2": ["dist/sweetalert2.min.js", "dist/sweetalert2.all.min.js"],
    "swagger-ui-dist": ["swagger-ui-bundle.js"],
    "crypto-js": ["crypto-js.js"],
    "js-cookie": ["dist/js.cookie.min.js", "src/js.cookie.js"],
    "magnific-popup": ["dist/jquery.magnific-popup.min.js"],
    "slick-carousel": ["slick/slick.min.js", "slick/slick.js"],
    "flatpickr": ["dist/flatpickr.min.js", "dist/flatpickr.js"],
    "dayjs": ["dayjs.min.js"],
    "hammerjs": ["hammer.min.js", "hammer.js"],
    "requirejs": ["require.js"],
    "mermaid": ["dist/mermaid.min.js"],
    "ace-builds": ["src-min-noconflict/ace.js"],
    "summernote": ["dist/summernote.min.js", "dist/summernote-lite.min.js"],
    "photoswipe": ["dist/photoswipe.min.js", "dist/umd/photoswipe.umd.min.js"],
    "preact": ["dist/preact.min.js"],
    "rxjs": ["dist/bundles/rxjs.umd.min.js", "bundles/rxjs.umd.min.js"],
    "vuex": ["dist/vuex.global.prod.js", "dist/vuex.min.js"],
    "vue-router": ["dist/vue-router.global.prod.js", "dist/vue-router.min.js"],
    "bootstrap-datepicker": ["dist/js/bootstrap-datepicker.min.js"],
    "bootstrap-table": ["dist/bootstrap-table.min.js"],
    "fullcalendar": ["index.global.min.js", "dist/fullcalendar.min.js", "main.min.js"],
    "clipboard": ["dist/clipboard.min.js"],
    "hls.js": ["dist/hls.min.js"],
    "dropzone": ["dist/min/dropzone.min.js", "dist/dropzone-min.js"],
    "sockjs-client": ["dist/sockjs.min.js"],
    "bootbox": ["dist/bootbox.min.js", "bootbox.min.js"],
}

# Libraries that do not write their npm version, and how they do write it.
WRITTEN = {
    "three": lambda v: [f'"{v.split(".")[1]}"', f"'{v.split('.')[1]}'"],
    "dojo": lambda v: ["major: {}, minor: {}, patch: {}".format(*v.split("."))],
}


def get(url, limit):
    req = urllib.request.Request(url, headers={"User-Agent": "fingerprint-corpus"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{url}: larger than {limit} bytes")
    return data


def cached(cache, name, url, limit):
    path = cache / re.sub(r"[^A-Za-z0-9._-]", "_", name)
    if not path.exists():
        path.write_bytes(get(url, limit))
    return path.read_bytes()


def pick_versions(versions):
    """The newest release and two older ones, a third and two thirds of the way."""
    stable = sorted(
        (tuple(map(int, v.split("."))), v)
        for v, m in versions.items()
        if re.fullmatch(r"\d+\.\d+\.\d+", v) and v != "0.0.0"
        and PERMISSIVE.search(licence(m))
    )
    if not stable:
        return []
    n = len(stable)
    return list(dict.fromkeys(stable[i][1] for i in (n - 1, n * 2 // 3, n // 3)))


def licence(meta):
    one = meta.get("license") or meta.get("licenses") or ""
    if isinstance(one, list):
        one = " OR ".join(x.get("type", "") if isinstance(x, dict) else str(x) for x in one)
    return one.get("type", "") if isinstance(one, dict) else str(one)


def excerpt(text, needles):
    spans = [(0, min(HEAD, len(text)))]
    found = 0
    for needle in needles:
        for m in re.finditer(r"(?<![0-9.])" + re.escape(needle) + r"(?![0-9]|-(?:alpha|beta|rc))", text):
            if found == MAX_WINDOWS:
                break
            found += 1
            spans.append((max(0, m.start() - BEFORE), min(len(text), m.end() + AFTER)))
    spans.sort()
    merged = [spans[0]]
    for s, e in spans[1:]:
        if s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else:
            merged.append((s, e))
    return "\n\n".join(text[s:e] for s, e in merged), found


def main():
    cache = pathlib.Path(sys.argv[1])
    cache.mkdir(parents=True, exist_ok=True)
    full = pathlib.Path(sys.argv[3]) if sys.argv[2:3] == ["--full"] else None
    out = []
    for package, wanted in PACKAGES.items():
        url = REGISTRY + package.replace("/", "%2f")
        doc = json.loads(cached(cache, package + ".json", url, 80 << 20))
        for version in pick_versions(doc["versions"]):
            meta = doc["versions"][version]
            tgz = cached(cache, f"{package}-{version}.tgz", meta["dist"]["tarball"], MAX_TARBALL)
            files = {}
            with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as tar:
                for m in tar:
                    # Read in memory only; nothing of the archive is written by its name.
                    if m.isfile() and m.size < MAX_UNPACKED:
                        name = m.name.split("/", 1)[-1]
                        if name in wanted or re.fullmatch(r"(?i)licen[cs]e(\.\w+)?", name) or not wanted:
                            files[name] = tar.extractfile(m).read().decode("utf-8", "replace")
            if not wanted:
                named = [str(meta.get(k, "")).removeprefix("./") for k in ("jsdelivr", "unpkg", "browser", "main")]
                named += [n[:-3] + ".min.js" for n in named if n.endswith(".js") and not n.endswith(".min.js")]
                picked = [n for n in dict.fromkeys(named) if n in files][:2]
            else:
                picked = [n for n in wanted if n in files][:2]
            if not picked:
                print(f"{package}@{version}: none of the files", file=sys.stderr)
            rights = [
                line.strip()
                for name, text in files.items() if re.match(r"(?i)licen[cs]e", name)
                for line in text.splitlines() if re.match(r"(?i)\s*(copyright )", line)
            ]
            for name in picked:
                text = files[name]
                needles = WRITTEN.get(package, lambda v: [v])(version)
                cut, found = excerpt(text, needles)
                out.append({
                    "package": package, "version": version, "file": name,
                    "licence": licence(meta), "copyright": rights[0] if rights else "",
                    "version_in_file": found > 0, "text": cut,
                })
                if full:
                    full.mkdir(parents=True, exist_ok=True)
                    (full / f"{len(out) - 1:04}.js").write_text(text, encoding="utf-8")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"{len(out)} files of {len({e['package'] for e in out})} packages, {OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
