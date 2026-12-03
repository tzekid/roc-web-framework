"""Install the project's pinned Roc and Zig compilers to a caller-supplied cache."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def install(cache):
    cpu = {"arm64":"arm64", "aarch64":"arm64", "x86_64":"x64", "amd64":"x64"}[platform.machine().lower()]
    key = cpu + {"Windows":"win","Linux":"linux","Darwin":"mac"}[platform.system()]
    specs = json.loads((ROOT / "vendor/toolchains.json").read_text())[key]
    cache = cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    for name, (url, digest) in specs.items():
        dest = cache / digest
        if not dest.is_dir():
            with tempfile.TemporaryDirectory(dir=cache) as tmp:
                tmp = Path(tmp)
                archive = tmp / "archive"
                subprocess.run(["curl","-fsSL","--retry","3",url,"-o",str(archive)],check=True)
                with archive.open("rb") as f:
                    if hashlib.file_digest(f,"sha256").hexdigest() != digest:
                        raise SystemExit(f"{name} checksum mismatch")
                unpack = tmp / "unpacked"
                unpack.mkdir()
                if zipfile.is_zipfile(archive):
                    with zipfile.ZipFile(archive) as z:
                        z.extractall(unpack)
                else:
                    with tarfile.open(archive) as t:
                        t.extractall(unpack,filter="data")
                unpack.rename(dest)
        executable = next(p for p in dest.rglob(name + (".exe" if os.name == "nt" else "")) if p.is_file())
        print(executable.parent)
        if "GITHUB_PATH" in os.environ:
            with open(os.environ["GITHUB_PATH"],"a",encoding="utf-8") as file:
                print(executable.parent,file=file)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory",type=Path)
    install(ap.parse_args().directory)
