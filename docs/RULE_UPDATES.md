# Keeping the ZAP rules up to date

<!-- Adapted from brainproxy's docs/RULE_UPDATES.md (Apache License 2.0); see NOTICE. -->

Most built-in passive checks ([CHECKS.md](CHECKS.md)) are Rust ports of ZAP's passive
scan rules: the `pscanrules`, `pscanrulesBeta` and `retire` add-ons of
[zaproxy/zap-extensions](https://github.com/zaproxy/zap-extensions) (Apache License 2.0).
ZAP's rules are Java code, so they can't be loaded as they are; what is data (pattern
lists, the Retire.js database, ZAP's advisory lists) is copied unchanged and embedded at
build time. This page explains how upstream changes reach OxyTalon.

## What is tracked

[`zap-sync.json`](../zap-sync.json) at the repository root records:

- `repository`, `branch` and two pins:
  - `commit`: the upstream commit the rule *code and texts* are ported from;
  - `data_commit`: the upstream commit the *data files* were copied from. It can be newer
    than `commit` (data refreshed while a rule change is still to be ported).
- `addons`: per tracked add-on, its Java package directory, its `Messages.properties`
  and ZAP's status (release, beta).
- `rules`: per ported rule, the ZAP class, add-on, plugin id, our check id, the
  upstream files it was ported from (the rule first, then same-package and `commonlib`
  helpers it uses), the `Messages.properties` key prefixes of its texts, and our files.
- `data_files`: upstream path → our copy under `crates/scan/data/`.
- `skipped`: rules deliberately not ported, each with the reason.

Every ported file starts with `//! Ported from ZAP <Class> (<add-on>, Apache License 2.0).`
A unit test (`crates/scan/src/catalog.rs`) keeps `zap-sync.json` in step with the code:
every ZAP id in the ports table is listed with the same check id, every built rule is
listed, every listed file exists and names its class, and the data files are exactly the
embedded ones. The same test checks that [CHECKS.md](CHECKS.md) is current.

## The drift report

```sh
python3 scripts/zap_drift.py                      # blobless clone of zap-extensions in a temp dir
python3 scripts/zap_drift.py --repo ../zap-extensions   # an existing clone (fetched first)
python3 scripts/zap_drift.py --repo ../zap-extensions --no-fetch --json
```

Python 3.9+ and git, standard library only. It compares the pins with upstream `main`
and reports:

- **Changed upstream**: rules whose upstream files changed since `commit`, with the files
  and the commit subjects (a change to a shared helper shows under every rule using it);
- **Texts changed upstream**: `Messages.properties` keys of a rule (by its prefixes)
  added, removed or changed since `commit`;
- **Removed or renamed upstream**: rules whose Java file is gone;
- **New upstream rules**: `*ScanRule` classes in a tracked add-on's package that are
  neither ported nor skipped (ZAP names every scan rule that way);
- **Add-on not found upstream**: a tracked add-on whose package is gone;
- **Data file differs from upstream**: our copy is not byte-identical to upstream `main`
  (with the commits since `data_commit`).

Exit code 0 means no drift, 10 drift found, anything else an error.

`.github/workflows/zap-drift.yml` runs it every Monday and on manual dispatch
(**Actions → ZAP rule drift → Run workflow**). It keeps one open issue, "ZAP rule drift"
(label `zap-drift`), with the latest report, and closes it when everything is in sync.
It never runs on pull requests and is not a required check. The script's own tests
(`scripts/test_zap_drift.py`, a fake upstream repository, no network) run in CI on Linux.

## Taking upstream changes

### Data files only

```sh
python3 scripts/zap_drift.py --update-data
cargo test -p oxytalon-scan      # every data file must still parse the way its rule reads it
```

`--update-data` copies each differing data file from upstream `main` over ours and sets
`data_commit` to upstream `main`. When no rule code or text has drifted it moves `commit`
there too; otherwise `commit` stays, so the rule changes keep showing until ported. A data
file removed upstream is reported and left alone (remove it, and its use, by hand). The
`every_data_file_is_valid` test parses every file with its rule's parser; regenerate
CHECKS.md if a description changed, then commit `crates/scan/data/` and `zap-sync.json`
together.

### Rule code or texts

1. Run the report and read the upstream diff for each listed rule, for example
   `git -C ../zap-extensions diff <commit> origin/main -- <files from the report>`.
2. Port the change into the file(s) under `ours`, with a test taken from ZAP's test
   changes where there are any. Alert texts are ZAP's `Messages.properties` texts.
3. A new rule: add the port under `crates/scan/src/zap/rules/`, register it in its
   module's `all()`, give it an entry in `crates/scan/src/zap/ports_table.rs` (or merge it
   into an existing check when one covers the same thing), and add it to `zap-sync.json`
   `rules`. Or add it to `skipped` with a reason.
4. A removed rule: remove the port and its entries, or keep it and note why.
5. Set `commit` (and `data_commit`, after `--update-data`) to the upstream commit you
   ported from, run `OXYTALON_BLESS=1 cargo test -p oxytalon-scan catalog` to refresh
   CHECKS.md, then the full test suite.

When `commit` moves, check every rule's changes, not only the one you were after: the
pin says all ports match that commit.

## Conventions of the ports

- Rules run as at ZAP's default (MEDIUM) alert threshold. Alerts ZAP raises only at the
  LOW threshold are not ported; each rule's header says which.
- ZAP's risk maps to severity (informational → info, low, medium, high), its confidence
  to ours (low, medium, high). Retire.js's
  "critical" maps to high, as in ZAP.
- Every finding keeps ZAP's alert id (`10035-1`), CWE, WASC and references. Further
  alerts of one rule (alert ids with `-N`) are findings of their own under the same check.
- Evidence of rules that can match secrets (session ids, sensitive URL parameters,
  credit card numbers, hashes) is redacted before it is stored.
