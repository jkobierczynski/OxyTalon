#!/usr/bin/env python3
# Adapted from brainproxy's scripts/test_zap_drift.py (Apache License 2.0); see NOTICE.
"""Tests for zap_drift.py against a throwaway upstream repository (no network).

Run: python3 scripts/test_zap_drift.py
"""

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True  # no scripts/__pycache__
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import zap_drift  # noqa: E402

JAVA = "addOns/pscanrules/src/main/java/org/zaproxy/zap/extension/pscanrules"
MESSAGES = "addOns/pscanrules/src/main/resources/org/zaproxy/zap/extension/pscanrules/resources/Messages.properties"
BETA = "addOns/pscanrulesBeta/src/main/java/org/zaproxy/zap/extension/pscanrulesBeta"
BETA_MESSAGES = "addOns/pscanrulesBeta/src/main/resources/Messages.properties"
DATA = "addOns/pscanrules/src/main/zapHomeFiles/xml/debug-error-messages.txt"
OURS_DATA = "crates/scan/data/debug-error-messages.txt"

BASE = {
    f"{JAVA}/AScanRule.java": "class AScanRule {}\n",
    f"{JAVA}/BScanRule.java": "class BScanRule {}\n",
    f"{JAVA}/CspUtils.java": "class CspUtils {}\n",
    f"{JAVA}/ExtensionPscanRules.java": "class ExtensionPscanRules {}\n",
    f"{JAVA}/SkippedScanRule.java": "class SkippedScanRule {}\n",
    f"{JAVA}/sub/NestedScanRule.java": "class NestedScanRule {}\n",
    MESSAGES: "pscanrules.a.name = A\npscanrules.a.desc = Long \\\n    text\npscanrules.b.name = B\n# pscanrules.a.comment = ignored\n",
    f"{BETA}/CScanRule.java": "class CScanRule {}\n",
    BETA_MESSAGES: "pscanbeta.c.name = C\n",
    DATA: "line one\n",
}

SYNC = {
    "repository": "",
    "branch": "main",
    "commit": "",
    "data_commit": "",
    "addons": {
        "pscanrules": {"java": JAVA, "messages": MESSAGES, "status": "release"},
        "pscanrulesBeta": {"java": BETA, "messages": BETA_MESSAGES, "status": "beta"},
    },
    "rules": [
        {"class": "AScanRule", "addon": "pscanrules", "plugin_id": 1, "check": "a",
         "upstream": [f"{JAVA}/AScanRule.java", f"{JAVA}/CspUtils.java"],
         "messages": ["pscanrules.a."], "ours": ["crates/scan/src/zap/rules/a.rs"]},
        {"class": "BScanRule", "addon": "pscanrules", "plugin_id": 2, "check": "b",
         "upstream": [f"{JAVA}/BScanRule.java"], "messages": ["pscanrules.b."], "ours": ["crates/scan/src/zap/rules/b.rs"]},
        {"class": "CScanRule", "addon": "pscanrulesBeta", "plugin_id": 3, "check": "c",
         "upstream": [f"{BETA}/CScanRule.java"], "messages": ["pscanbeta.c."], "ours": ["crates/scan/src/zap/rules/c.rs"]},
    ],
    "data_files": [{"upstream": DATA, "ours": OURS_DATA}],
    "skipped": {"SkippedScanRule": {"addon": "pscanrules", "plugin_id": 9, "reason": "test"}},
}

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
       "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"]


class Upstream:
    """A fake zap-extensions repository, a clone of it, and an OxyTalon root."""

    def __init__(self, tmp):
        self.tmp = pathlib.Path(tmp)
        self.repo = self.tmp / "upstream"
        self.root = self.tmp / "oxytalon"
        subprocess.run([*GIT, "init", "-q", "-b", "main", str(self.repo)], check=True)
        self.pinned = self.commit(BASE, "initial")
        subprocess.run([*GIT, "clone", "-q", str(self.repo), str(self.tmp / "clone")], check=True)
        sync = json.loads(json.dumps(SYNC))
        sync.update(repository=str(self.repo), commit=self.pinned, data_commit=self.pinned)
        self.root.mkdir()
        (self.root / "zap-sync.json").write_text(json.dumps(sync, indent=2) + "\n")
        data = self.root / OURS_DATA
        data.parent.mkdir(parents=True)
        data.write_bytes(BASE[DATA].encode())

    def commit(self, files, message, remove=()):
        for name, text in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        for name in remove:
            (self.repo / name).unlink()
        subprocess.run([*GIT, "-C", str(self.repo), "add", "-A"], check=True)
        subprocess.run([*GIT, "-C", str(self.repo), "commit", "-qm", message], check=True)
        return subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()

    def sync(self):
        return json.loads((self.root / "zap-sync.json").read_text())

    def run(self, *flags):
        out = io.StringIO()
        err = io.StringIO()
        argv = ["zap_drift", "--repo", str(self.tmp / "clone"), *flags]
        with mock.patch.object(zap_drift, "ROOT", self.root), \
                mock.patch.object(zap_drift, "SYNC", self.root / "zap-sync.json"), \
                mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                zap_drift.main()
            except SystemExit as e:
                return e.code, out.getvalue()
        raise AssertionError("main() did not exit")


class Drift(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.up = Upstream(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def report(self, *flags):
        code, out = self.up.run("--json", *flags)
        return code, json.loads(out)

    def test_in_sync(self):
        code, out = self.up.run()
        self.assertEqual(code, 0)
        self.assertIn("No drift.", out)

    def test_changed_rule_lists_its_files_and_commit_subjects(self):
        self.up.commit({f"{JAVA}/AScanRule.java": "class AScanRule { int x; }\n"}, "Fix A")
        self.up.commit({f"{JAVA}/CspUtils.java": "class CspUtils { int y; }\n"}, "Tidy CSP helper")
        code, r = self.report()
        self.assertEqual(code, 10)
        self.assertEqual([c["class"] for c in r["changed"]], ["AScanRule"])
        changed = r["changed"][0]
        self.assertEqual(changed["files"], [f"{JAVA}/AScanRule.java", f"{JAVA}/CspUtils.java"])
        self.assertEqual([c.split(" ", 1)[1] for c in changed["commits"]], ["Tidy CSP helper", "Fix A"])
        self.assertEqual(changed["check"], "a")

    def test_text_changes_are_attributed_by_key_prefix(self):
        messages = BASE[MESSAGES].replace("    text", "    text, longer").replace("# pscanrules.a.comment = ignored", "# changed comment")
        self.up.commit({MESSAGES: messages}, "Reword A")
        code, r = self.report()
        self.assertEqual(code, 10)
        self.assertEqual(r["messages_changed"], [
            {"class": "AScanRule", "plugin_id": 1, "check": "a", "ours": ["crates/scan/src/zap/rules/a.rs"],
             "keys": ["pscanrules.a.desc"]}])
        self.assertEqual(r["changed"], [])

    def test_removed_rule(self):
        self.up.commit({}, "Drop B", remove=[f"{JAVA}/BScanRule.java"])
        code, out = self.up.run()
        self.assertEqual(code, 10)
        self.assertIn("Removed or renamed upstream: BScanRule (2, check b)", out)

    def test_new_rules_but_not_skipped_helpers_or_nested_classes(self):
        self.up.commit({f"{JAVA}/NewScanRule.java": "class NewScanRule {}\n",
                        f"{JAVA}/NewUtils.java": "class NewUtils {}\n",
                        f"{JAVA}/AbstractThingScanRule.java": "abstract class AbstractThingScanRule {}\n",
                        f"{BETA}/sub/DeepScanRule.java": "class DeepScanRule {}\n",
                        f"{BETA}/OtherScanRule.java": "class OtherScanRule {}\n"}, "New rules")
        code, r = self.report()
        self.assertEqual(code, 10)
        self.assertEqual(r["unported"], [
            {"addon": "pscanrules", "class": "NewScanRule", "status": "release"},
            {"addon": "pscanrulesBeta", "class": "OtherScanRule", "status": "beta"}])

    def test_a_port_only_covers_its_own_addon(self):
        self.up.commit({f"{BETA}/AScanRule.java": "class AScanRule {}\n"}, "Same name in beta")
        _, r = self.report()
        self.assertEqual(r["unported"], [{"addon": "pscanrulesBeta", "class": "AScanRule", "status": "beta"}])

    def test_missing_addon(self):
        self.up.commit({}, "Retire beta", remove=[f"{BETA}/CScanRule.java"])
        code, out = self.up.run()
        self.assertEqual(code, 10)
        self.assertIn("Add-on not found upstream: pscanrulesBeta", out)

    def test_data_file_differs_and_update_data_moves_both_pins(self):
        head = self.up.commit({DATA: "line one\nline two\n"}, "More debug messages")
        code, out = self.up.run()
        self.assertEqual(code, 10)
        self.assertIn(f"Data file differs from upstream: {DATA} -> {OURS_DATA}", out)
        self.assertIn("More debug messages", out)

        code, _ = self.up.run("--update-data")
        self.assertEqual(code, 0)
        self.assertEqual((self.up.root / OURS_DATA).read_text(), "line one\nline two\n")
        self.assertEqual((self.up.sync()["commit"], self.up.sync()["data_commit"]), (head, head))
        code, out = self.up.run()
        self.assertEqual(code, 0)
        self.assertIn("No drift.", out)

    def test_local_edit_to_a_data_file_is_reported(self):
        (self.up.root / OURS_DATA).write_text("edited\n")
        code, r = self.report()
        self.assertEqual(code, 10)
        self.assertEqual([d["ours"] for d in r["data_changed"]], [OURS_DATA])

    def test_update_data_keeps_the_code_pin_when_rules_drifted(self):
        self.up.commit({f"{JAVA}/BScanRule.java": "class BScanRule { int z; }\n"}, "Fix B")
        head = self.up.commit({DATA: "new\n"}, "New data")
        code, r = self.report("--update-data")
        self.assertEqual(code, 10)
        self.assertEqual([c["class"] for c in r["changed"]], ["BScanRule"])
        self.assertEqual((self.up.root / OURS_DATA).read_text(), "new\n")
        sync = self.up.sync()
        self.assertEqual((sync["commit"], sync["data_commit"]), (self.up.pinned, head))
        # The data is in sync now; the rule change is still drift until ported.
        code, r = self.report()
        self.assertEqual((code, r["data_changed"], [c["class"] for c in r["changed"]]), (10, [], ["BScanRule"]))

    def test_data_file_gone_upstream_is_reported_and_left_alone(self):
        self.up.commit({}, "Drop data", remove=[DATA])
        code, r = self.report("--update-data")
        self.assertEqual(code, 10)  # still to be resolved by hand
        self.assertTrue(r["data_changed"][0]["missing_upstream"])
        self.assertEqual((self.up.root / OURS_DATA).read_text(), BASE[DATA])
        self.assertEqual(self.up.sync()["data_commit"], self.up.pinned)


class Properties(unittest.TestCase):
    def test_parse(self):
        raw = b"# c\n! c\na.b = one\nc.d:two\ne.f three\ng = x \\\n   y\nh = 50\\\\\ni = j\n"
        self.assertEqual(zap_drift.properties(raw),
                         {"a.b": "one", "c.d": "two", "e.f": "three", "g": "x y", "h": "50\\\\", "i": "j"})


if __name__ == "__main__":
    unittest.main()
