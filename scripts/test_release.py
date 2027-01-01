#!/usr/bin/env python3
"""Tests of the release scripts (scripts/release). No network, no build."""

import copy
import json
import os
import pathlib
import struct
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
import programs  # noqa: E402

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


def windows_program(code=b"code" * 5, signature=b"", behind=b""):
    """The smallest thing that is laid out as a 64-bit Windows program."""
    data = bytearray(400) + code
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<H", data, 88, 0x20B)
    if signature:
        data += b"\0" * (-len(data) % 8)
        struct.pack_into("<II", data, 88 + 144, len(data), len(signature))
        struct.pack_into("<I", data, 88 + 64, 12345)  # the checksum follows
    return bytes(data + signature + behind)


def macos_program(code=b"code" * 5, signature=b"", behind=b""):
    """A 64-bit Mach-O of one segment, with a signature of any length."""
    start = 32 + 72 + 16
    rest = code + b"\0" * (-(start + len(code)) % 16)
    size = len(rest) + len(signature)
    segment = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__LINKEDIT", 0, size, start, size, 1, 1, 0, 0)
    commands = segment + (struct.pack("<IIII", 0x1D, 16, start + len(rest), len(signature)) if signature else b"")
    head = struct.pack("<IIIIIIII", 0xFEEDFACF, 0, 0, 2, 2 if signature else 1, len(commands), 0, 0)
    return (head + commands).ljust(start, b"\0") + rest + signature + behind


class Programs(unittest.TestCase):
    """A signature is the only thing that may differ from the build."""

    def setUp(self):
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.signers = {"windows": {"name": "N", "since": "1.2.0"}, "macos": None}

    def archive(self, files, where="."):
        out = self.dir / where / "oxytalon-1.2.0-windows-x86_64.zip"
        out.parent.mkdir(exist_ok=True)
        with zipfile.ZipFile(out, "w") as z:
            for name, data in files.items():
                z.writestr(f"oxytalon-1.2.0-windows-x86_64/{name}", data)
        return out

    def built(self, files):
        archive = self.archive(files, "built")
        return {
            "version": "1.2.0",
            "platform": "windows-x86_64",
            "archive": {"name": archive.name, "sha256": buildinfo.sha256(archive)},
            "contents": programs.contents(archive),
        }

    def test_a_signature_does_not_change_the_hash_and_everything_else_does(self):
        for make in (windows_program, macos_program):
            plain = programs.digest(make())
            self.assertEqual(plain, programs.digest(make(signature=b"s" * 64)), make)
            self.assertEqual(plain, programs.digest(make(signature=b"t" * 4096)), make)
            self.assertNotEqual(plain, programs.digest(make(code=b"evil" * 5)), make)
            signed = make(signature=b"s" * 64)
            for at in range(len(signed) - 64):
                changed = bytearray(signed)
                changed[at] ^= 0x41
                try:
                    other = programs.digest(bytes(changed))
                except programs.Strange:
                    continue
                # Only what signing itself writes may change unseen: the
                # checksum of a PE file, the sizes of a Mach-O's last segment.
                free = range(152, 156) if make is windows_program else [*range(64, 72), *range(80, 88)]
                self.assertTrue(other != plain or at in free, (make, at))

    def test_bytes_that_no_signature_covers_are_refused(self):
        for make in (windows_program, macos_program):
            with self.assertRaises(programs.Strange):
                programs.digest(make(signature=b"s" * 64, behind=b"extra"))
            with self.assertRaises(programs.Strange):
                programs.digest(make(signature=b"s" * 64)[:-8])
        with self.assertRaises(programs.Strange):
            programs.digest(b"MZ")

    def test_a_signed_archive_is_held_against_the_build(self):
        files = {"oxytalon.exe": windows_program(), "NOTICE": b"n", "README.txt": b"not signed"}
        signed = {**files, "oxytalon.exe": windows_program(signature=b"s" * 64), "README.txt": b"signed"}
        build = self.built(files)
        self.assertEqual(programs.check(build, self.archive(signed), True)[0], [])
        for change, says in (
            ({"oxytalon.exe": windows_program(b"evil" * 5, b"s" * 64)}, "oxytalon.exe is not what was built"),
            ({"NOTICE": b"m"}, "NOTICE is not what was built"),
            ({"version.dll": b"d"}, "version.dll was not built"),
            ({"../x": b"d"}, "unexpected file"),
        ):
            problems, _ = programs.check(build, self.archive({**signed, **change}), True)
            self.assertIn(says, " ".join(problems))
        del signed["NOTICE"]
        self.assertEqual(programs.check(build, self.archive(signed), True)[0], ["NOTICE is missing"])

    def test_an_archive_that_should_be_signed_and_is_not_is_refused(self):
        files = {"oxytalon.exe": windows_program()}
        build, archive = self.built(files), self.archive(files)
        self.assertEqual(programs.check(build, archive, False)[0], [])
        self.assertEqual(programs.check(build, archive, True)[0], ["it is not signed"])
        # Packed again, so that it is not the archive that was built.
        again = self.archive({**files, "README.txt": b"signed, it says"})
        self.assertIn("oxytalon.exe is not signed", programs.check(build, again, True)[0])

    def test_an_older_record_vouches_only_for_its_own_archive(self):
        files = {"oxytalon.exe": windows_program()}
        build = self.built(files)
        del build["contents"]
        self.assertEqual(programs.check(build, self.archive(files), False)[0], [])
        self.assertTrue(programs.check(build, self.archive({"oxytalon.exe": windows_program(signature=b"s" * 8)}), False)[0])

    def test_who_signs_counts_from_a_version_on(self):
        for version, who in (("1.1.9", None), ("1.2.0", "N"), ("1.2.0-rc.1", "N"), ("1.10.0", "N"), ("2.0.0", "N")):
            self.assertEqual(programs.signer("windows-x86_64", version, self.signers), who, version)
        self.assertIsNone(programs.signer("macos-aarch64", "9.0.0", self.signers))
        self.assertIsNone(programs.signer("linux-x86_64", "9.0.0", self.signers))

    def test_only_what_was_built_and_then_signed_is_taken_back(self):
        names = ("oxytalon.exe", "oxytalon-desktop.exe")
        plain = {n: windows_program(n.encode().ljust(24)) for n in names}
        signed = {n: windows_program(n.encode().ljust(24), b"s" * 64) for n in names}
        archive = self.archive({**plain, "THIRD-PARTY-LICENSES.txt": b"texts"})
        back = self.dir / "back.zip"

        def take(files):
            with zipfile.ZipFile(back, "w") as z:
                for name, data in files.items():
                    z.writestr(name, data)
            return programs.take(archive, back)

        self.assertEqual(take(signed), {**signed, "THIRD-PARTY-LICENSES.txt": b"texts"})
        swapped = dict(zip(names, reversed(signed.values())))
        for files, says in (
            (plain, "is not signed"),
            ({**signed, names[1]: windows_program(b"evil" * 5, b"s" * 64)}, "is not what was built"),
            (swapped, "is not what was built"),
            ({names[0]: signed[names[0]]}, "it should hold"),
            ({**signed, "version.dll": b"d"}, "it should hold"),
            ({names[0]: signed[names[0]], "../oxytalon-desktop.exe": signed[names[1]]}, "it should hold"),
        ):
            with self.assertRaisesRegex(programs.Strange, says):
                take(files)
        out = self.dir / "taken"
        out.mkdir()
        done = run(sys.executable, HERE / "programs.py", "take", archive, back, out)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("FAILED", done.stderr)
        self.assertEqual(list(out.iterdir()), [])

    def test_a_draft_may_wait_for_its_windows_signature_only(self):
        # A copy of the script, beside a list of who signs of its own.
        tool = self.dir / "programs.py"
        tool.write_bytes((HERE / "programs.py").read_bytes())
        (self.dir / "buildinfo.py").write_bytes((HERE / "buildinfo.py").read_bytes())
        build = self.built({"oxytalon.exe": windows_program()})
        (self.dir / "b.json").write_text(json.dumps({"builds": [build]}))
        (self.dir / "signers.json").write_text(json.dumps(self.signers))
        for unsigned, code in (("", 1), ("windows", 0), ("1", 0), ("macos", 1)):
            done = run(sys.executable, tool, "check", self.dir / "b.json", self.dir / "built", OXYTALON_UNSIGNED=unsigned)
            self.assertEqual(done.returncode, code, (unsigned, done.stdout, done.stderr))
        for version, name in (("1.1.0", ""), ("1.2.0", "N")):
            self.assertEqual(run(sys.executable, tool, "signer", "windows-x86_64", version).stdout.strip(), name)

    def test_the_signers_file_is_well_formed(self):
        entries = json.loads((HERE / "signers.json").read_text())
        self.assertEqual(set(entries), {"macos", "windows"})
        for e in filter(None, entries.values()):
            self.assertEqual(set(e), {"name", "since"})
            programs.number(e["since"])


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

    def test_programs_that_were_not_built_are_refused(self):
        # Attested and in the list, but not what BUILDINFO.json describes.
        name = f"{self.NAME}.tar.gz"
        build = built(archive={"name": name, "sha256": buildinfo.sha256(self.dist / name)})
        for digest, code in ((build["archive"]["sha256"], 0), ("0" * 64, 1)):
            build["archive"]["sha256"] = digest
            (self.dist / "BUILDINFO.json").write_text(json.dumps({"builds": [build]}))
            files = [*self.files, "BUILDINFO.json"]
            sums = subprocess.check_output(["shasum", "-a", "256", *files], cwd=self.dist)
            (self.dist / "SHA256SUMS").write_bytes(sums)
            done = self.verify(["SHA256SUMS", *files])
            self.assertEqual(done.returncode, code, done.stdout + done.stderr)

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


# A `gh` with one release, in $RELEASE, that vouches for all but $UNATTESTED.
DRAFT_GH = """#!/bin/sh
case "$1 $2" in
  "release view") echo "$DRAFT" ;;
  "release download") cp "$RELEASE"/* "$7" ;;
  "attestation verify")
    case " $* " in *" --source-ref refs/tags/v1.2.0 --source-digest abc --deny-self-hosted-runners "*) ;; *) exit 9 ;; esac
    [ "$(basename "$3")" != "$UNATTESTED" ] ;;
  *) exit 9 ;;
esac
"""


@unittest.skipIf(sys.platform == "win32", "bash scripts")
class TakeDraft(unittest.TestCase):
    ARCHIVE = "oxytalon-1.2.0-windows-x86_64.zip"

    def setUp(self):
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.release = self.dir / "release"
        (self.dir / "bin").mkdir()
        gh = self.dir / "bin" / "gh"
        gh.write_text(DRAFT_GH)
        gh.chmod(0o755)
        for name, data in (
            ("cli", windows_program()), ("desktop", windows_program(b"desk" * 5)), ("licences", b"texts"),
        ):  # fmt: skip
            (self.dir / name).write_bytes(data)
        done = run("bash", HERE / "package.sh", "1.2.0", "windows-x86_64", self.dir / "cli", self.dir / "desktop",
                   self.release, THIRD_PARTY=str(self.dir / "licences"))  # fmt: skip
        self.assertEqual(done.returncode, 0, done.stderr)
        for platform in ("linux-x86_64", "linux-aarch64", "macos-aarch64", "macos-x86_64"):
            (self.release / f"oxytalon-1.2.0-{platform}.tar.gz").write_text("archive")
            (self.release / f"oxytalon-1.2.0-{platform}.cdx.json").write_text("sbom")
        (self.release / "oxytalon-1.2.0-windows-x86_64.cdx.json").write_text("sbom")
        (self.release / "BUILDINFO.json").write_text("{}")
        with zipfile.ZipFile(self.release / "windows-signed-on-pc.zip", "w") as z:
            z.writestr("oxytalon.exe", windows_program(signature=b"s" * 64))
            z.writestr("oxytalon-desktop.exe", windows_program(b"desk" * 5, b"s" * 64))

    def take(self, **env):
        return run("bash", HERE / "take-draft.sh", "v1.2.0", "abc", self.dir / "b", self.dir / "s", **{
            "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "RELEASE": str(self.release), "DRAFT": "true",
            "UNATTESTED": "", **env,
        })  # fmt: skip

    def test_a_signed_draft_is_taken_and_can_be_taken_again(self):
        for _ in range(2):
            done = self.take()
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(len(list((self.dir / "b").iterdir())), 11)
            self.assertEqual([f.name for f in (self.dir / "s").iterdir()], [self.ARCHIVE])
            with zipfile.ZipFile(self.dir / "s" / self.ARCHIVE) as z:
                top = self.ARCHIVE.removesuffix(".zip")
                self.assertTrue(programs.is_signed(z.read(f"{top}/oxytalon.exe")))
                self.assertIn(b"are code-signed", z.read(f"{top}/README.txt"))
            # As after a try that stopped when the signed archive was uploaded.
            (self.release / self.ARCHIVE).write_bytes((self.dir / "s" / self.ARCHIVE).read_bytes())

    def test_what_may_not_be_finished_is_refused(self):
        self.assertIn("not a draft", self.take(DRAFT="false").stderr)
        for name in (self.ARCHIVE, "BUILDINFO.json", "oxytalon-1.2.0-linux-x86_64.tar.gz"):
            self.assertNotEqual(self.take(UNATTESTED=name).returncode, 0, name)
        (self.release / "windows-signed-on-pc.zip").unlink()
        self.assertIn("sign-on-pc.ps1 -Version 1.2.0", self.take().stderr)
        self.assertFalse((self.dir / "s").exists())


if __name__ == "__main__":
    unittest.main()
