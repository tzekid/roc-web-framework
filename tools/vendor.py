"""Materialize the pinned native sources and build their TLS dependency."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

from build_lock import locked

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".build"
LOCK = json.loads((ROOT / "vendor/sources.json").read_text())


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sources():
    downloads, source_root = CACHE / "distfiles", CACHE / "vendor"
    downloads.mkdir(parents=True, exist_ok=True)
    source_root.mkdir(exist_ok=True)
    for name, spec in LOCK.items():
        dest = source_root / name
        marker = dest / ".rf-source"
        if marker.is_file() and marker.read_text() == spec["sha256"]:
            continue

        archive = downloads / name
        with tempfile.TemporaryDirectory(dir=source_root) as tmp:
            tmp = Path(tmp)
            if not archive.is_file() or digest(archive) != spec["sha256"]:
                new = tmp / "download"
                subprocess.run(["curl", "-fLsS", "--retry", "3", spec["url"], "-o", str(new)], check=True)
                if digest(new) != spec["sha256"]:
                    raise SystemExit(f"{name} archive hash mismatch")
                new.replace(archive)
            contents = tmp / "contents"
            contents.mkdir()
            if zipfile.is_zipfile(archive):
                with zipfile.ZipFile(archive) as z:
                    z.extractall(contents)
            else:
                with tarfile.open(archive) as tar:
                    tar.extractall(contents, filter="data")
            (unpacked,) = contents.iterdir()
            (unpacked / ".rf-source").write_text(spec["sha256"])
            if dest.exists():
                previous = tmp / "previous"
                dest.rename(previous)
            try:
                unpacked.rename(dest)
            except OSError:
                if not marker.is_file() or marker.read_text() != spec["sha256"]:
                    raise
    return source_root


def build_tls(root, jobs):
    prefix = CACHE / "tls"
    stamped = prefix / ".rf-source"
    stamp = LOCK["openssl"]["sha256"] + platform.machine() + platform.system() + os.getenv("CC", "")
    if stamped.is_file() and stamped.read_text() == stamp:
        return prefix
    work = CACHE / "tls-build"
    work.mkdir(exist_ok=True)
    args = ["perl", str(root / "openssl" / "Configure"), "no-shared", "no-tests", "no-module", "--libdir=lib", f"--prefix={prefix}"]
    windows = os.name == "nt"
    if windows:
        args += ["VC-WIN64A", "no-asm"]
    subprocess.run(args, cwd=work, check=True)
    make = ["nmake"] if windows else ["make", f"-j{jobs}"]
    for target in ["build_sw", "install_dev"]:
        subprocess.run([*make, target], cwd=work, check=True)
    stamped.write_text(stamp)
    return prefix


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sources-only", action="store_true")
    ap.add_argument("-j", type=int, default=min(8, os.cpu_count() or 1))
    opts = ap.parse_args()
    with locked(CACHE / "vendor.lock"):
        root = sources()
        if not opts.sources_only:
            print(build_tls(root, opts.j))
