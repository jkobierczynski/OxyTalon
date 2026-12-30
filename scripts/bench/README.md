# Scanner accuracy benchmark

`vulnapps.py` measures OxyTalon's active scanner against deliberately
vulnerable applications and records false-positive and false-negative rates in
[`docs/SCANNER_APPS.md`](../../docs/SCANNER_APPS.md). It complements the
network-free rule benchmark in `crates/core/tests/scanner_quality.rs`
([`docs/SCANNER_QUALITY.md`](../../docs/SCANNER_QUALITY.md) lists the rules): that one
proves each rule on a lab it ships; this one measures the whole scanner,
end to end, over real apps and a large third-party corpus.

**Run these apps only locally in your own environment or in CI.** They are
intentionally insecure. Everything here binds to loopback.

## What it does

For every test case the driver sends one request through
`oxytalon active scan` with only that category's rule enabled, against an app
running on loopback, and scores the result against the app's ground truth:

- a **true positive** is a real vulnerability the scanner raised a finding for,
- a **false negative** is a real vulnerability it missed,
- a **false positive** is a finding on a safe case,
- a **true negative** is a safe case it left alone.

It reports recall (hits / real vulns), the false-positive rate
(alarms / safe cases) and precision, overall and per app and category, plus a
breakdown of the false negatives by cause.

A fresh project is used per run (`--fresh`, on by default): findings dedupe
across scans, so a reused project would under-count new findings.

## Apps

### VAmPI (lightweight, CI-friendly)

```
docker compose -f scripts/bench/docker-compose.yml up -d
python3 -I scripts/bench/vulnapps.py --apps vampi
docker compose -f scripts/bench/docker-compose.yml down
```

VAmPI is a Flask REST API with a vulnerable mode (port 5001) and a safe mode
(port 5002), so the benchmark measures false positives as well as recall on a
modern API.

### Modern frameworks and API architectures (DVGA + Juice Shop)

```
docker compose -f scripts/bench/docker-compose.yml --profile modern up -d
python3 -I scripts/bench/vulnapps.py --apps modern
docker compose -f scripts/bench/docker-compose.yml --profile modern down
```

These exercise insertion points the OWASP Benchmark (Java servlets) and VAmPI
(path-segment REST) do not:

- **DVGA** (`dolevf/dvga`, port 5013): a GraphQL API. The driver tests SQL
  injection in a GraphQL string argument (`pastes(filter:)`, a SQLite error
  oracle) through OxyTalon's GraphQL insertion point, with the integer
  `paste(id:)` argument as a safe control. It needs `WEB_HOST=0.0.0.0`
  (set in the compose file) or its published port never reaches it.
- **Juice Shop** (`bkimminich/juice-shop`, port 3000): a Node/Express +
  Angular single-page app with a REST and GraphQL backend. The driver tests
  SQL injection in a REST query parameter (`/rest/products/search?q=`) and in
  a JSON request body (`/rest/user/login` email), with the parameterized
  `/api/Products/1` as a safe control.

Unlike the OWASP Benchmark, these ship no machine-readable ground truth, so
each case is a documented, black-box-confirmable injectable operation paired
with a safe control. They are curated spot-checks of modern-stack insertion
points, not a full corpus; `docs/SCANNER_APPS.md` labels them so.

### OWASP Benchmark 1.2 (large corpus)

The [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) is 1572
judgeable test cases across SQL injection, command injection, path traversal,
XSS, LDAP and XPath injection, each with ground truth. It is ~3.7 GB and not
vendored here.

```
# build and run the app (produces an image serving https://localhost:8443/benchmark/)
git clone https://github.com/OWASP-Benchmark/BenchmarkJava
cd BenchmarkJava && ./runBenchmark.sh      # or the project's Docker image
# copy its ground truth where the driver looks:
#   expectedresults-1.2.csv and benchmark-crawler-http.xml
mkdir -p /tmp/lab/bench
cp expectedresults-1.2.csv data/benchmark-crawler-http.xml /tmp/lab/bench/

python3 -I scripts/bench/vulnapps.py \
    --apps benchmark,vampi --intrusive \
    --benchmark-data /tmp/lab/bench --benchmark-host localhost:8443
```

Notes on the Benchmark that the driver handles or works around:

- **Multiple parameters.** Most cases send a tainted parameter plus fixed
  companions the servlet also reads. The driver sends them all; the scanner
  fuzzes every point.
- **Cookie cases are POST.** The cookie servlets read the cookie only in
  `doPost`, so the driver posts them.
- **Path traversal needs a readable target and depth.** The image ships an
  empty `/etc/passwd`, so a successful traversal reads nothing; the driver
  seeds a realistic one (`--benchmark-container`, `--no-seed` to skip) and runs
  path traversal at high strength, because the sink directory is five deep.
  Some path-traversal cases are write-sinks (`FileOutputStream`) that return no
  content, so no black-box scanner can confirm them.

## Options

```
--apps benchmark,vampi        which apps to run
--intrusive                   also run time-based / blind rules (needed for blind injection)
--strength medium             scan strength (path traversal overrides to high)
--verify standard             finding verification level
--limit N                     at most N cases per category (quick smoke runs)
--workers 16                  parallel scans
--report docs/SCANNER_APPS.md where to write the Markdown report
--json-out FILE               also write the raw results as JSON
--no-fresh                    reuse the project (faster, but under-counts)
```

## Authenticated scanning

This benchmark measures unauthenticated accuracy: the vulnerable apps here
(OWASP Benchmark, VAmPI, DVGA, Juice Shop) expose their injectable endpoints
without a login, so there is no authentication-gated injection for the driver
to score, and the report carries no authenticated row. Authenticated scanning
(active, template and DOM scans taking a session profile) is measured instead
by the deterministic lab tests in `crates/core/tests/active_session.rs`,
`templates.rs` and `dom_scan.rs`. See
[`docs/AUTHENTICATED_SCANNING.md`](../../docs/AUTHENTICATED_SCANNING.md) for the
before/after those tests measure and how to scan your own logged-in target with
`--session-profile`.

## CI

`.github/workflows/scanner-apps.yml` runs the lightweight apps on a schedule
and on demand (`workflow_dispatch`). The OWASP Benchmark is not run in CI by
default because of its size; run it locally for the full corpus.
