#!/usr/bin/env python3
"""Tie a signed release to the build that BUILDINFO.json describes.

    programs.py check BUILDINFO DIR     the archives in DIR hold what was built
    programs.py hash PROGRAM...         SHA-256 without the code signature
    programs.py same ARCHIVE ARCHIVE    two archives differ in signatures only
    programs.py take BUILT ZIP DIR      the signed programs in ZIP, if they were built
    programs.py signer PLATFORM [VERSION]   who signs it (may be empty)
    programs.py signed VERSION          the platforms somebody must have signed

A code signature changes a program's bytes, so the checksum of a signed
program says nothing about the build. `contents` in BUILDINFO.json has the
checksum of every file in the archive, and for a program that of its bytes
without the signature. `check` reads the published archives the same way:
only README.txt (it tells whether the programs are signed) and the files that
hold a signature may differ. signers.json names who signs, as in
{"windows": {"name": NAME, "since": VERSION}}: a release that should be signed
and is not is refused, unless OXYTALON_UNSIGNED=1 says that this is a test, or
OXYTALON_UNSIGNED=windows that the Windows programs are still to be signed.
Standard library only.
"""

import hashlib
import json
import os
import pathlib
import re
import struct
import sys
import tarfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
# These differ between the unsigned and the signed archive: the text about the
# signature, the seal of the app bundle, and Apple's notarization ticket.
MAY_DIFFER = {
    "README.txt",
    "OxyTalon.app/Contents/_CodeSignature/CodeResources",
    "OxyTalon.app/Contents/CodeResources",
}


class Strange(Exception):
    """A file that is not laid out as a release's is."""


def padded(data, to):
    return data + b"\0" * (-len(data) % to)


def pe_unsigned(data):
    """A Windows program without its Authenticode signature."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise Strange("not a Windows program")
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic != 0x20B:
        raise Strange("not a 64-bit Windows program")
    checksum, table = optional + 64, optional + 112 + 4 * 8
    at, size = struct.unpack_from("<II", data, table)
    if at or size:
        # Anything behind the signature would be covered by nothing.
        if at % 8 or at + size != len(data) or at < table:
            raise Strange("its signature is not at the end of the file")
        data = data[:at]
    data = bytearray(data)
    struct.pack_into("<I", data, checksum, 0)
    struct.pack_into("<II", data, table, 0, 0)
    return padded(bytes(data), 8)


def macho_unsigned(data):
    """A macOS program without its code signature."""
    count, size = struct.unpack_from("<II", data, 16)
    at, end, signature, linkedit = 32, 32 + size, None, None
    for _ in range(count):
        command, length = struct.unpack_from("<II", data, at)
        if length < 8 or at + length > end:
            raise Strange("damaged load commands")
        if command == 0x1D:  # LC_CODE_SIGNATURE
            if signature or length != 16:
                raise Strange("damaged code signature command")
            signature = at
        elif command == 0x19 and data[at + 8 : at + 24].rstrip(b"\0") == b"__LINKEDIT":
            linkedit = at
        at += length
    if at != end or linkedit is None:
        raise Strange("damaged load commands")
    commands, rest = data[32:end], data[end:]
    if signature is not None:
        offset, length = struct.unpack_from("<II", data, signature + 8)
        if offset + length != len(data) or offset < end:
            raise Strange("its signature is not at the end of the file")
        commands = data[32:signature] + data[signature + 16 : end]
        rest = b"\0" * 16 + data[end:offset]
        if linkedit > signature:
            linkedit -= 16
        count, size = count - 1, size - 16
    out = bytearray(padded(data[:32] + commands + rest, 16))
    struct.pack_into("<II", out, 16, count, size)
    # The last segment spans the signature, so its size says how long that is.
    start = struct.unpack_from("<Q", out, linkedit + 40)[0]
    struct.pack_into("<Q", out, linkedit + 32, 0)
    struct.pack_into("<Q", out, linkedit + 48, len(out) - start)
    return bytes(out)


def is_signed(data):
    """Whether a program has a signature that is more than an ad-hoc one."""
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        return struct.unpack_from("<I", data, pe + 24 + 112 + 4 * 8 + 4)[0] > 0
    if data[:4] == b"\xcf\xfa\xed\xfe":
        at = 32
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            command, length, offset = struct.unpack_from("<III", data, at)
            if command == 0x1D:
                # The table of its parts; 0x10000 is the one with certificates,
                # which an ad-hoc signature has empty (8 bytes) or not at all.
                for i in range(struct.unpack_from(">I", data, offset + 8)[0]):
                    kind, part = struct.unpack_from(">II", data, offset + 12 + 8 * i)
                    if kind == 0x10000:
                        return struct.unpack_from(">I", data, offset + part + 4)[0] > 8
            at += length
    return False


def unsigned(data):
    """The bytes of a file without a code signature, if it is a program."""
    try:
        if data[:2] == b"MZ":
            return pe_unsigned(data)
        if data[:4] == b"\xcf\xfa\xed\xfe":
            return macho_unsigned(data)
    except struct.error as e:
        raise Strange("cut short") from e
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        raise Strange("a program for several processors")
    return data


def digest(data):
    return hashlib.sha256(unsigned(data)).hexdigest()


def members(archive):
    """(name, bytes) of each file in a release archive."""
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if not info.is_dir():
                    yield info.filename, z.read(info)
    else:
        with tarfile.open(archive) as tar:
            for info in tar:
                if info.isfile():
                    yield info.name, tar.extractfile(info).read()
                elif not info.isdir():
                    raise Strange(f"{info.name} is neither a file nor a directory")


def contents(archive):
    """{path inside the archive's directory: SHA-256 without a signature}."""
    archive = pathlib.Path(archive)
    top = re.sub(r"\.(zip|tar\.gz)$", "", archive.name) + "/"
    found = {}
    for name, data in members(archive):
        path = name.removeprefix(top)
        if path == name or path in found or ".." in path.split("/") or "\\" in path:
            raise Strange(f"unexpected file {name}")
        try:
            found[path] = digest(data)
        except Strange as e:
            raise Strange(f"{path}: {e}") from e
    return found


def number(version):
    return tuple(int(n) for n in re.match(r"(\d+)\.(\d+)\.(\d+)", version).groups())


def signer(platform, version=None, signers=None):
    """Who signs this platform's programs, or None when this version has no signature."""
    if signers is None:
        signers = json.loads((HERE / "signers.json").read_text("utf-8"))
    entry = signers.get(platform.split("-")[0])
    if entry and (version is None or number(version) >= number(entry["since"])):
        return entry["name"]
    return None


def differences(built, now):
    """What is not the same in two archives' contents, signatures aside."""
    for path in sorted((set(built) | set(now)) - MAY_DIFFER):
        if path not in now:
            yield f"{path} is missing"
        elif path not in built:
            yield f"{path} was not built"
        elif built[path] != now[path]:
            yield f"{path} is not what was built"


def check(build, archive, must_be_signed):
    """(problems, what was found) for one platform's archive."""
    if hashlib.sha256(archive.read_bytes()).hexdigest() == build["archive"]["sha256"]:
        if must_be_signed:
            return ["it is not signed"], ""
        return [], "the archive as it was built, not signed"
    built = build.get("contents")
    if built is None:
        return ["it is not the archive that was built, and BUILDINFO.json does not list its files"], ""
    try:
        now = contents(archive)
    except (Strange, OSError, zipfile.BadZipFile, tarfile.TarError) as e:
        return [str(e)], ""
    problems = list(differences(built, now))
    if must_be_signed:
        for name, data in members(archive):
            if data[:2] == b"MZ" or data[:4] == b"\xcf\xfa\xed\xfe":
                if not is_signed(data):
                    problems.append(f"{name.split('/', 1)[-1]} is not signed")
    return problems, "without their signatures, the programs are the ones that were built"


def take(built, signed):
    """The signed Windows programs of a zip of just those, and the licence texts
    of the archive they were built into. Raises Strange for any other program."""
    names = ["oxytalon-desktop.exe", "oxytalon.exe"]
    top = built.name.removesuffix(".zip") + "/"
    files = {name.removeprefix(top): data for name, data in members(built)}
    found = {"THIRD-PARTY-LICENSES.txt": files["THIRD-PARTY-LICENSES.txt"]}
    with zipfile.ZipFile(signed) as z:
        if sorted(z.namelist()) != names:
            raise Strange(f"it should hold {' and '.join(names)}, and holds {', '.join(z.namelist())}")
        for name in names:
            data = z.read(name)
            if data[:2] != b"MZ" or digest(data) != digest(files[name]):
                raise Strange(f"{name} is not what was built")
            if not is_signed(data):
                raise Strange(f"{name} is not signed")
            found[name] = data
    return found


def main():
    match sys.argv[1:]:
        case ["check", info, folder]:
            unsigned_ok = os.environ.get("OXYTALON_UNSIGNED", "")
            good, seen = True, set()
            for build in json.loads(pathlib.Path(info).read_text("utf-8"))["builds"]:
                archive = pathlib.Path(folder) / pathlib.Path(build["archive"]["name"]).name
                if not archive.is_file():
                    continue
                seen.add(archive.name)
                test = unsigned_ok in ("1", build["platform"].split("-")[0])
                must = not test and signer(build["platform"], build["version"]) is not None
                problems, found = check(build, archive, must)
                for p in problems:
                    print(f"FAILED  {archive.name}: {p}", file=sys.stderr)
                if not problems:
                    print(f"ok      {archive.name}: {found}")
                good &= not problems
            for archive in sorted(pathlib.Path(folder).glob("oxytalon-*")):
                if archive.name.endswith((".zip", ".tar.gz")) and archive.name not in seen:
                    print(f"FAILED  {archive.name}: BUILDINFO.json does not describe it", file=sys.stderr)
                    good = False
            sys.exit(0 if good else 1)
        case ["hash", *programs] if programs:
            for p in programs:
                print(f"{digest(pathlib.Path(p).read_bytes())}  {p}")
        case ["same", one, other]:
            found = list(differences(contents(one), contents(other)))
            print("\n".join(found) or "the same programs, signatures aside")
            sys.exit(1 if found else 0)
        case ["take", built, archive, folder]:
            try:
                found = take(pathlib.Path(built), archive)
            except (Strange, KeyError, zipfile.BadZipFile) as e:
                sys.exit(f"FAILED  {archive}: {e}")
            for name, data in found.items():
                (pathlib.Path(folder) / name).write_bytes(data)
        case ["signer", platform, *version] if len(version) < 2:
            print(signer(platform, *version) or "")
        case ["signed", version]:
            runners = {"windows-x86_64": "windows-latest", "macos-aarch64": "macos-15", "macos-x86_64": "macos-15"}
            print(json.dumps([{"platform": p, "os": os_} for p, os_ in runners.items() if signer(p, version)]))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
