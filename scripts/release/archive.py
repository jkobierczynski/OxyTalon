#!/usr/bin/env python3
"""Pack a directory into a .tar.gz or .zip that depends on its contents only.

    python3 scripts/release/archive.py DIRECTORY ARCHIVE

The entries are sorted, belong to nobody, carry the date SOURCE_DATE_EPOCH and
are 0755 (directories, and files named like our binaries) or 0644, whatever
the machine's umask, clock and file system say. `tar` and `7z` cannot be made
to do that the same way on Linux, macOS and Windows. Standard library only.
"""

import gzip
import io
import os
import pathlib
import stat
import sys
import tarfile
import time
import zipfile

EXECUTABLES = {"oxytalon", "oxytalon-desktop", "oxytalon.exe", "oxytalon-desktop.exe"}


def entries(top):
    """(name in the archive, path, mode) of everything under `top`, sorted."""
    paths = [top, *top.rglob("*")]
    found = []
    for path in paths:
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise SystemExit(f"{path}: only files and directories can be packed")
        name = path.relative_to(top.parent).as_posix()
        mode = 0o755 if path.is_dir() or path.name in EXECUTABLES else 0o644
        found.append((name, path, mode))
    return sorted(found, key=lambda e: e[0])


def write_tar(top, out, epoch):
    with open(out, "wb") as raw, gzip.GzipFile("", "wb", 9, raw, mtime=epoch) as packed:
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, path, mode in entries(top):
                info = tarfile.TarInfo(name)
                info.mode, info.mtime = mode, epoch
                if path.is_dir():
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                else:
                    data = path.read_bytes()
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))


def write_zip(top, out, epoch):
    date = time.gmtime(max(epoch, 315532800))[:6]  # zip dates start in 1980
    with zipfile.ZipFile(out, "w") as packed:
        for name, path, mode in entries(top):
            folder = path.is_dir()
            info = zipfile.ZipInfo(name + "/" if folder else name, date)
            info.create_system = 3  # Unix, so that the mode counts
            info.external_attr = ((stat.S_IFDIR if folder else stat.S_IFREG) | mode) << 16
            if folder:
                info.external_attr |= 0x10
                packed.writestr(info, b"")
            else:
                info.compress_type = zipfile.ZIP_DEFLATED
                packed.writestr(info, path.read_bytes(), compresslevel=9)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    top, out = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2]
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    (write_zip if out.endswith(".zip") else write_tar)(top, out, epoch)


if __name__ == "__main__":
    main()
