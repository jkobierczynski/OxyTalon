#!/usr/bin/env python3
"""Tests of the release scripts (scripts/release). No network, no build."""

import copy
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
import zipfile

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent / "release"
sys.path.insert(0, str(HERE))

import buildinfo  # noqa: E402
import deps  # noqa: E402

EPOCH = "1700000000"
CLEAN = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/"), "SOURCE_DATE_EPOCH": EPOCH}


def run(*command, **env):
    return subprocess.run(
        [str(c) for c in command],
        env={**CLEAN, **env},
        check=False,
        capture_output=True,
        text=True,
    )


def built(platform="linux-x86_64", **changes):
    return {
        "version": "1.0.0",
        "platform": platform,
        "commit": "a" * 40,
        "source_date_epoch": int(EPOCH),
        "tools": {"rustc": "1", "cc": ["gcc 1"]},
        "binaries": {"oxytalon": "11", "oxytalon-desktop": "22"},
        "archive": {"name": "x.tar.gz", "sha256": "33"},
        **changes,
    }


class Linked(unittest.TestCase):
    """Which crates the licence texts and the software list name."""

    def test_a_library_compiled_in_by_a_build_script_is_named(self):
        def dep(name, kind):
            return {"pkg": name, "dep_kinds": [{"kind": kind, "target": None}]}

        names = ["app", "sqlite", "sqlite3mc-src", "cc", "normal"]
        needs = {
            "app": [dep("sqlite", None), dep("normal", None), dep("cc", "build")],
            "sqlite": [dep("sqlite3mc-src", "build"), dep("cc", "build")],
            # What the library itself needs for its build is not in the binary.
            "sqlite3mc-src": [dep("cc", "build")],
        }
        meta = {
            "workspace_members": ["app", "sqlite"],
            "packages": [{"id": n, "name": n} for n in names],
            "resolve": {"nodes": [{"id": n, "deps": needs.get(n, [])} for n in names]},
        }
        with unittest.mock.patch.object(deps, "metadata", lambda target: meta):
            _, _, edges = deps.linked(["app=any"])
        self.assertEqual(set(edges), {"app", "sqlite", "sqlite3mc-src", "normal"})
        self.assertEqual(edges["sqlite"], {"sqlite3mc-src"})


class Compare(unittest.TestCase):
    def test_the_same_bytes_are_identical_whatever_the_tools(self):
        report, good = buildinfo.compare([built()], [built(tools={"rustc": "2"})])
        self.assertTrue(good)
        self.assertIn("Identical", report)

    def test_other_bytes_from_the_same_tools_fail(self):
        for change in (
            {"binaries": {"oxytalon": "99", "oxytalon-desktop": "22"}},
            {"binaries": {"oxytalon": "11"}},
            {"archive": {"name": "x.tar.gz", "sha256": "99"}},
            {"commit": "b" * 40},
        ):
            report, good = buildinfo.compare([built()], [built(**change)])
            self.assertFalse(good, change)
            self.assertIn("**Different**", report)

    def test_other_tools_explain_other_bytes_and_are_named(self):
        new = built(tools={"rustc": "1", "cc": ["gcc 2"]}, archive={"name": "x", "sha256": "9"})
        report, good = buildinfo.compare([built()], [new])
        self.assertTrue(good)
        self.assertIn("other tools: cc", report)
        self.assertNotIn("Identical", report)

    def test_a_platform_that_was_not_rebuilt_fails(self):
        both = [built(), built("macos-aarch64")]
        self.assertFalse(buildinfo.compare(both, both[:1])[1])
        self.assertFalse(buildinfo.compare(both[:1], both)[1])
        self.assertTrue(buildinfo.compare(both, copy.deepcopy(both))[1])

    def test_records_of_two_commits_are_not_merged(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "a").write_text(json.dumps(built()))
            (d / "b").write_text(json.dumps(built("macos-aarch64", commit="b" * 40)))
            self.assertNotEqual(run(sys.executable, HERE / "buildinfo.py", "merge", d / "o", d / "a", d / "b").returncode, 0)
            self.assertFalse((d / "o").exists())


@unittest.skipIf(sys.platform == "win32", "bash scripts")
class Package(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("cli", "desktop", "licences"):
            (self.dir / name).write_text(name)

    def package(self, platform, out, **env):
        done = run(
            "bash", HERE / "package.sh", "1.2.3", platform, self.dir / "cli",
            self.dir / "desktop", self.dir / out, THIRD_PARTY=str(self.dir / "licences"), **env,
        )  # fmt: skip
        self.assertEqual(done.returncode, 0, done.stderr)
        return pathlib.Path(done.stdout.splitlines()[-1])

    def test_the_same_input_gives_the_same_archive(self):
        for platform in ("linux-x86_64", "windows-x86_64"):
            first = self.package(platform, "one").read_bytes()
            for name in ("cli", "desktop", "licences"):
                os.utime(self.dir / name, (1, 1))
                (self.dir / name).chmod(0o600)
            old = os.umask(0o077)
            try:
                self.assertEqual(first, self.package(platform, "two", TZ="Asia/Tokyo").read_bytes())
            finally:
                os.umask(old)

    def test_archives_hold_the_files_and_the_programs_can_run(self):
        with tarfile.open(self.package("linux-x86_64", "tar")) as tar:
            files = {m.name.split("/", 1)[-1]: m for m in tar.getmembers()}
        self.assertLessEqual(
            {"oxytalon", "oxytalon-desktop", "LICENSE-MIT", "NOTICE", "README.txt", "THIRD-PARTY-LICENSES.txt"},
            set(files),
        )
        self.assertEqual(files["oxytalon"].mode & 0o777, 0o755)
        self.assertEqual(files["NOTICE"].mode & 0o777, 0o644)
        self.assertEqual({(m.uid, m.mtime) for m in files.values()}, {(0, int(EPOCH))})

    def test_the_readme_says_whether_the_programs_are_signed(self):
        for env, says in (({}, "are not code-signed"), ({"SIGNED": "1"}, "are code-signed")):
            with zipfile.ZipFile(self.package("windows-x86_64", "zip", **env)) as z:
                readme = z.read("oxytalon-1.2.3-windows-x86_64/README.txt").decode()
            self.assertIn(says, readme)

    def test_signing_without_its_secrets_fails(self):
        archive = self.package("windows-x86_64", "unsigned")
        done = run("bash", HERE / "sign-windows.sh", "1.2.3", archive, self.dir / "signed",
                   WINDOWS_SIGN_STORETYPE="CERTUMCLOUD")  # fmt: skip
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("WINDOWS_SIGN_STOREPASS", done.stderr)
        done = run("bash", HERE / "sign-macos.sh", "1.2.3", "macos-aarch64", archive, self.dir / "signed",
                   MACOS_SIGN_IDENTITY="Developer ID Application: X")  # fmt: skip
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.dir / "signed").exists())


# A `gh` that vouches for the files whose names are in $ATTESTED.
GH = """#!/bin/sh
name=$3
case " $* " in *" --source-ref refs/tags/v1.0.0 "*" --deny-self-hosted-runners "*) ;; *) exit 9 ;; esac
case " $ATTESTED " in *" $name "*) ;; *) exit 1 ;; esac
case "$*" in *cyclonedx*) cat "$SBOM" ;; esac
"""


@unittest.skipIf(sys.platform == "win32", "bash scripts")
class Verify(unittest.TestCase):
    NAME = "oxytalon-1.0.0-linux-x86_64"

    def setUp(self):
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin, self.dist = self.dir / "bin", self.dir / "dist"
        self.bin.mkdir()
        self.dist.mkdir()
        (self.bin / "gh").write_text(GH)
        (self.bin / "gh").chmod(0o755)
        (self.dist / f"{self.NAME}.tar.gz").write_text("archive")
        (self.dist / f"{self.NAME}.cdx.json").write_text('{"b": 1,\n "a": 2}')
        (self.dir / "sbom").write_text('{"a":2,"b":1}')
        self.files = [f"{self.NAME}.tar.gz", f"{self.NAME}.cdx.json"]
        sums = subprocess.check_output(["shasum", "-a", "256", *self.files], cwd=self.dist)
        (self.dist / "SHA256SUMS").write_bytes(sums)

    def verify(self, attested=None):
        return run(
            "bash", HERE / "verify.sh", "v1.0.0", self.dist,
            PATH=f"{self.bin}:{os.environ['PATH']}", OXYTALON_COMMIT="a" * 40,
            ATTESTED=" ".join(["SHA256SUMS", *self.files] if attested is None else attested),
            SBOM=str(self.dir / "sbom"),
        )  # fmt: skip

    def refused(self, done, says):
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(says, done.stderr)

    def test_a_good_release_passes(self):
        done = self.verify()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("attested for this archive", done.stdout)

    def test_a_changed_file_is_refused(self):
        (self.dist / self.files[0]).write_text("other")
        self.refused(self.verify(), "not the file SHA256SUMS lists")

    def test_a_file_nobody_attested_is_refused(self):
        self.refused(self.verify(["SHA256SUMS", self.files[1]]), f"{self.files[0]}: provenance")
        self.refused(self.verify(self.files), "SHA256SUMS: provenance")

    def test_another_sbom_is_refused(self):
        (self.dir / "sbom").write_text('{"a":2,"b":3}')
        self.refused(self.verify(), "not attested for")

    def test_a_file_outside_the_list_is_refused(self):
        (self.dist / "oxytalon-1.0.0-windows-x86_64.zip").write_text("extra")
        self.refused(self.verify(), "not in SHA256SUMS")

    def test_nothing_to_check_is_no_success(self):
        for f in self.files:
            (self.dist / f).unlink()
        self.assertEqual(self.verify().returncode, 2)


if __name__ == "__main__":
    unittest.main()
