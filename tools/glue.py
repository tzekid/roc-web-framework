"""Regenerate the native ABI from the exact glue specification for Roc 0.1.0."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
PIN="ee835686f9eae076bee7422c26e7cf8deb20aa0e"
SHA="1863ef8ed10f4222f8ca4147fe8548c69cdb6618e380f7029df235704c1ca33b"
def main(check):
    spec=ROOT/".build"/"glue"/"ZigGlue.roc"
    spec.parent.mkdir(parents=True,exist_ok=True)
    if not spec.exists():
        subprocess.run(["curl","-fsSL",f"https://raw.githubusercontent.com/roc-lang/roc/{PIN}/src/glue/src/ZigGlue.roc","-o",spec],check=True)
    digest=hashlib.sha256(spec.read_bytes()).hexdigest()
    if digest!=SHA:raise SystemExit("Roc glue specification checksum mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["roc","glue",spec,tmp,ROOT/"platform/main.roc"],check=True)
        generated=(Path(tmp)/"roc_platform_abi.zig").read_bytes()
        dest=ROOT/"native/roc_platform_abi.zig"
        if check:
            if generated!=dest.read_bytes():raise SystemExit("Regenerate the native ABI with python3 tools/glue.py")
        else:dest.write_bytes(generated)

if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--check",action="store_true");main(ap.parse_args().check)
