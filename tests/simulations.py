"""Run the shipping scheduler and SQLite against reproducible simulated events."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def pkg_flags(*packages):
    return shlex.split(
        subprocess.check_output(
            ["pkg-config", "--cflags", "--libs", *packages], text=True
        )
    )


def main():
    subprocess.run(
        ["zig", "test", "native/scheduler.zig", "-O", "ReleaseSafe"],
        cwd=ROOT,
        check=True,
    )
    sqlite_flags = pkg_flags("sqlite3")
    storage_flags = pkg_flags("sqlite3", "libuv")
    with tempfile.TemporaryDirectory() as work:
        work_dir = Path(work)
        disk_bin = work_dir / ("disk-sim.exe" if os.name == "nt" else "disk-sim")
        subprocess.run(
            ["cc", "-std=c11", "-O2", ROOT / "tests/disk_sim.c", *sqlite_flags, "-o", disk_bin],
            check=True,
        )
        subprocess.run([disk_bin], check=True)

        sched_obj = work_dir / "scheduler.o"
        subprocess.run(
            [
                "zig",
                "build-obj",
                str(ROOT / "native/scheduler.zig"),
                "-O",
                "ReleaseSafe",
                "-fPIC",
                f"-femit-bin={sched_obj}",
            ],
            cwd=ROOT,
            check=True,
        )
        net_storage_bin = work_dir / (
            "sim-network-storage.exe" if os.name == "nt" else "sim-network-storage"
        )
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                str(ROOT / "tests/sim_network_storage.c"),
                str(ROOT / "native/storage.c"),
                str(sched_obj),
                *storage_flags,
                "-o",
                str(net_storage_bin),
            ],
            check=True,
        )
        subprocess.run([str(net_storage_bin)], check=True)


if __name__ == "__main__":
    main()
