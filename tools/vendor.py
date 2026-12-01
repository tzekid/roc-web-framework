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


def sources(only=None):
    downloads, source_root = CACHE / "distfiles", CACHE / "vendor"
    downloads.mkdir(parents=True, exist_ok=True)
    source_root.mkdir(exist_ok=True)
    for name, spec in LOCK.items():
        if only is not None and name != only:
            continue
        dest = source_root / name
        marker = dest / ".rf-source"
        if marker.is_file() and marker.read_text() == spec["sha256"]:
            continue

        archive = downloads / name
        with tempfile.TemporaryDirectory(dir=source_root) as tmp:
            tmp = Path(tmp)
            if not archive.is_file() or digest(archive) != spec["sha256"]:
                new = tmp / "download"
                url=spec["url"]
                for attempt in range(3):
                    fetch=url if attempt==0 else url+("&" if "?" in url else "?")+f"rf_digest={spec['sha256']}&attempt={attempt}"
                    status=subprocess.run(["curl","-fLsS","--retry","2","--max-time","240",fetch,"-o",str(new)])
                    if status.returncode==0 and digest(new)==spec["sha256"]:break
                else:
                    raise SystemExit(f"{name}: unable to obtain the exact source archive pinned in vendor/sources.json")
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


def install_tls_artifacts(source, work, prefix):
    # Configure with installation paths suitable on end-user systems. Stage only
    # the development inputs needed by the SDK, without baking the build cache
    # path into OpenSSL as its run-time certificate or provider directory.
    headers=prefix/"include"/"openssl"
    libraries=prefix/"lib"
    headers.mkdir(parents=True,exist_ok=True)
    libraries.mkdir(parents=True,exist_ok=True)
    for folder in (source/"include"/"openssl",work/"include"/"openssl"):
        for header in sorted(folder.glob("*.h")):
            shutil.copy2(header,headers/header.name)
    for name in ("crypto","ssl"):
        candidates=[work/("lib"+name+suffix) for suffix in (".a",".lib")]
        built=next((x for x in candidates if x.is_file()),None)
        if built is None:raise SystemExit(f"OpenSSL build did not produce the static {name} library")
        shutil.copy2(built,libraries/built.name)


def build_tls(root, jobs):
    prefix = CACHE / "tls"
    stamped = prefix / ".rf-source"
    stamp = LOCK["openssl"]["sha256"] + platform.machine() + platform.system() + os.getenv("CC", "") + "-relocatable-1"
    if stamped.is_file() and stamped.read_text() == stamp:
        return prefix
    work = CACHE / "tls-build"
    work.mkdir(exist_ok=True)
    args = ["perl", str(root / "openssl" / "Configure"), "no-shared", "no-tests", "no-module", "--libdir=lib", ("--prefix=C:/roc-web" if os.name=="nt" else "--prefix=/usr"),("--openssldir=C:/ProgramData/ssl" if os.name=="nt" else "--openssldir=/etc/ssl")]
    windows = os.name == "nt"
    if windows:
        args += ["VC-WIN64A", "no-asm"]
    subprocess.run(args, cwd=work, check=True)
    make = ["nmake"] if windows else ["make", f"-j{jobs}"]
    subprocess.run([*make,"build_sw"],cwd=work,check=True)
    install_tls_artifacts(root/"openssl",work,prefix)
    stamped.write_text(stamp)
    return prefix


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sources-only", action="store_true")
    ap.add_argument("--only", choices=sorted(LOCK), help="Materialize one locked source archive")
    ap.add_argument("-j", type=int, default=min(8, os.cpu_count() or 1))
    opts = ap.parse_args()
    with locked(CACHE / "vendor.lock"):
        root = sources(opts.only)
        if not opts.sources_only and not opts.only:
            print(build_tls(root, opts.j))
