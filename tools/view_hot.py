#!/usr/bin/env python3
"""Zero-rebuild view hot-reload coordinator for opt-in checked ViewPlan templates.

Classifies template edits against the active compiled generation's structural/contract
digest:
  - Compatible markup-only edit on opt-in (`hot`/`plan`) templates:
      Atomically writes validated RFVW literal bytecode sidecars to `sidecar_dir`
      (temp file + fsync + os.replace) with zero Roc rebuild and zero re-init.
  - Broken template edit (syntax, HTML balance, missing field, type error):
      Writes no sidecar, emits precise `file:line:col` diagnostics, and preserves
      the last good view.
  - Structural/type/contract change, added/removed template, non-opt-in template,
    or non-template code change:
      Signals `rebuild_required` so the caller runs the compiled Roc generation path.

CLI usage:
    python3 tools/view_hot.py init   --app-dir <dir> --sidecar-dir <dir> [--generation 0] [--plan] [--json]
    python3 tools/view_hot.py apply  --app-dir <dir> --sidecar-dir <dir> [--generation 0] [--plan] [--json]
    python3 tools/view_hot.py sync   --app-dir <dir> --sidecar-dir <dir> --generation <N> [--plan] [--json]
    python3 tools/view_hot.py status --sidecar-dir <dir> [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

# Support both `import tools.view_hot` and running `python3 tools/view_hot.py` directly.
_THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import views as views_mod  # noqa: E402

WATCHED_EXTENSIONS = frozenset({".roc", ".html", ".rocstache", ".sql", ".json", ".css", ".js"})
IGNORED_DIRS = frozenset({"generated", "node_modules", "zig-out", "targets", "vendor", "__pycache__"})
STATE_FILENAME = "views_state.json"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REBUILD_REQUIRED = 2


def safe_sidecar_filename(view_name: str) -> str:
    """Map validated view key (`Menu`, `admin/Panel`) to traversal-proof sidecar filename."""
    if not view_name or view_name.startswith("/") or view_name.endswith("/") or "//" in view_name:
        raise ValueError(f"invalid view name: {view_name!r}")
    for ch in view_name:
        if not (ch.isalnum() or ch in ("_", "/")):
            raise ValueError(f"invalid character in view name: {view_name!r}")
    return view_name.replace("/", ".") + ".vbc"


def _atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    """Atomically write binary file via same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vbc_tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_json(path: pathlib.Path, obj: dict[str, Any]) -> None:
    payload = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes(path, payload)


def _discover_view_dirs(app_dir: pathlib.Path, explicit_dirs: list[pathlib.Path] | None = None) -> list[pathlib.Path]:
    if explicit_dirs is not None:
        return [d.resolve() for d in explicit_dirs if d.is_dir()]
    found: list[pathlib.Path] = []
    for name in ("templates", "views"):
        cand = app_dir / name
        if cand.is_dir():
            found.append(cand.resolve())
    return found


def snapshot_app_files(app_dir: pathlib.Path) -> dict[str, str]:
    """Return `{rel_posix_path: sha256_hex}` for all watched source files under `app_dir`."""
    root = app_dir.resolve()
    snap: dict[str, str] = {}
    for directory, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in IGNORED_DIRS)
        for name in sorted(names):
            if name.startswith("."):
                continue
            p = pathlib.Path(directory) / name
            if p.suffix not in WATCHED_EXTENSIONS:
                continue
            try:
                data = p.read_bytes()
            except OSError:
                continue
            rel = p.relative_to(root).as_posix()
            snap[rel] = hashlib.sha256(data).hexdigest()
    return snap


def _is_template_path(app_dir: pathlib.Path, rel_posix: str, view_dirs: list[pathlib.Path]) -> bool:
    abs_p = (app_dir / rel_posix).resolve()
    if abs_p.suffix not in views_mod.TEMPLATE_EXTENSIONS:
        return False
    for vd in view_dirs:
        if abs_p.is_relative_to(vd):
            return True
    return False


@dataclass
class HotDecision:
    action: str  # "hot_swapped" | "rebuild_required" | "error" | "noop"
    generation: int = 0
    revision: int = 0
    reason: str = ""
    updated_views: list[str] = field(default_factory=list)
    changed_files: list[str] = field(default_factory=list)
    error: str | None = None
    diagnostics: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class ViewHotSession:
    """Stateful coordinator bridging template saves to atomic RFVW dev sidecars."""

    def __init__(
        self,
        app_dir: pathlib.Path,
        sidecar_dir: pathlib.Path,
        generation: int = 0,
        force_plan: bool = False,
        view_dirs: list[pathlib.Path] | None = None,
    ) -> None:
        self.app_dir = app_dir.resolve()
        self.sidecar_dir = sidecar_dir.resolve()
        self.generation = int(generation)
        self.revision = 0
        self.force_plan = bool(force_plan)
        self._explicit_view_dirs = [d.resolve() for d in view_dirs] if view_dirs is not None else None

        # Baseline compiled generation state
        self.file_snapshot: dict[str, str] = {}
        # key -> {"src_dir": str, "plan_enabled": bool, "structural_digest": str,
        #         "default_sha256": str, "active_sha256": str}
        self.baseline: dict[str, dict[str, Any]] = {}
        self.last_error: str | None = None
        self.last_diagnostics: list[dict[str, Any]] = []

    @property
    def state_path(self) -> pathlib.Path:
        return self.sidecar_dir / STATE_FILENAME

    def _view_dirs(self) -> list[pathlib.Path]:
        return _discover_view_dirs(self.app_dir, self._explicit_view_dirs)

    def _compile_all_in_memory(self) -> dict[str, tuple[str, views_mod.AnalyzedTemplate, views_mod.CompiledViewPlan, bool]]:
        """Compile all configured view directories in memory. Raises views.ViewError on error."""
        compiled: dict[str, tuple[str, views_mod.AnalyzedTemplate, views_mod.CompiledViewPlan, bool]] = {}
        for vd in self._view_dirs():
            plans, _ = views_mod.compile_plans_in_memory(vd, enable_plan=self.force_plan)
            for key, (analyzed, plan, plan_enabled) in plans.items():
                if key in compiled:
                    raise views_mod.ViewError(
                        [
                            views_mod.Diagnostic(
                                analyzed.parsed.rel_path,
                                1,
                                1,
                                f"duplicate view key `{key}` across template directories",
                                key,
                            )
                        ]
                    )
                compiled[key] = (str(vd), analyzed, plan, plan_enabled)
        return compiled

    def _clear_stale_sidecars(self) -> list[str]:
        removed: list[str] = []
        if not self.sidecar_dir.is_dir():
            return removed
        for p in sorted(self.sidecar_dir.glob("*.vbc")):
            try:
                p.unlink()
                removed.append(str(p))
            except OSError:
                pass
        return removed

    def _save_state(self, status: str = "ok") -> None:
        self.sidecar_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "app_dir": str(self.app_dir),
            "sidecar_dir": str(self.sidecar_dir),
            "force_plan": self.force_plan,
            "status": status,
            "generation": self.generation,
            "revision": self.revision,
            "baseline": self.baseline,
            "file_snapshot": self.file_snapshot,
            "last_error": self.last_error,
            "diagnostics": self.last_diagnostics,
        }
        _atomic_write_json(self.state_path, payload)

    def load_state(self) -> bool:
        """Restore persisted session state from `views_state.json`. Returns True if loaded."""
        if not self.state_path.is_file():
            return False
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        self.generation = int(data.get("generation", self.generation))
        self.revision = int(data.get("revision", 0))
        self.force_plan = bool(data.get("force_plan", self.force_plan))
        self.baseline = dict(data.get("baseline", {}))
        self.file_snapshot = dict(data.get("file_snapshot", {}))
        self.last_error = data.get("last_error")
        self.last_diagnostics = list(data.get("diagnostics", []))
        return True

    def initialize(self, generation: int | None = None) -> dict[str, Any]:
        """Record the compiled baseline for the current generation and clean stale sidecars."""
        if generation is not None:
            self.generation = int(generation)
        self.revision = 0
        self.last_error = None
        self.last_diagnostics = []
        self.sidecar_dir.mkdir(parents=True, exist_ok=True)
        self._clear_stale_sidecars()

        compiled = self._compile_all_in_memory()
        self.baseline = {}
        for key, (vd, _analyzed, plan, plan_enabled) in sorted(compiled.items()):
            self.baseline[key] = {
                "src_dir": vd,
                "plan_enabled": plan_enabled,
                "structural_digest": plan.structural_digest_hex,
                "default_sha256": plan.default_sha256_hex,
                "active_sha256": plan.default_sha256_hex,
                "sidecar_file": safe_sidecar_filename(key),
            }
        self.file_snapshot = snapshot_app_files(self.app_dir)
        self._save_state("ok")
        return {
            "ok": True,
            "generation": self.generation,
            "revision": self.revision,
            "views": sorted(self.baseline.keys()),
            "plan_views": sorted(k for k, v in self.baseline.items() if v["plan_enabled"]),
        }

    def on_generation_swapped(self, generation: int) -> dict[str, Any]:
        """Called after a full Roc rebuild swaps in a new code generation."""
        if int(generation) < self.generation:
            raise ValueError(f"cannot move generation backwards ({generation} < {self.generation})")
        return self.initialize(generation=int(generation))

    def classify_and_apply(self, generation: int | None = None) -> HotDecision:
        """Inspect file changes and either atomically hot-swap sidecars, report error, or request rebuild."""
        active_gen = self.generation if generation is None else int(generation)
        if active_gen != self.generation:
            return HotDecision(
                action="rebuild_required",
                generation=active_gen,
                revision=self.revision,
                reason=f"generation mismatch (session={self.generation}, requested={active_gen})",
            )

        current_files = snapshot_app_files(self.app_dir)
        all_keys = set(self.file_snapshot.keys()) | set(current_files.keys())
        changed = sorted(k for k in all_keys if self.file_snapshot.get(k) != current_files.get(k))
        if not changed:
            return HotDecision(
                action="noop",
                generation=self.generation,
                revision=self.revision,
                reason="no files changed",
            )

        view_dirs = self._view_dirs()
        non_template = [rel for rel in changed if not _is_template_path(self.app_dir, rel, view_dirs)]
        if non_template:
            return HotDecision(
                action="rebuild_required",
                generation=self.generation,
                revision=self.revision,
                reason=f"non-template source changed: {', '.join(non_template)}",
                changed_files=changed,
            )

        # Only template files changed — validate & compile all templates strictly in memory.
        try:
            compiled = self._compile_all_in_memory()
        except views_mod.ViewError as exc:
            diags = [d.to_dict() for d in exc.diagnostics]
            err_text = str(exc)
            self.last_error = err_text
            self.last_diagnostics = diags
            self.file_snapshot = current_files
            self._save_state("error")
            return HotDecision(
                action="error",
                generation=self.generation,
                revision=self.revision,
                reason="template check failed; last good view preserved",
                changed_files=changed,
                error=err_text,
                diagnostics=diags,
            )

        # Check template set compatibility (added or removed renderable page templates require rebuild).
        base_keys = set(self.baseline.keys())
        new_keys = set(compiled.keys())
        if base_keys != new_keys:
            added = sorted(new_keys - base_keys)
            removed = sorted(base_keys - new_keys)
            return HotDecision(
                action="rebuild_required",
                generation=self.generation,
                revision=self.revision,
                reason=f"template set changed (added={added}, removed={removed})",
                changed_files=changed,
            )

        # Check structural/contract digest and opt-in status for every template.
        to_update: list[tuple[str, views_mod.CompiledViewPlan, dict[str, Any]]] = []
        for key in sorted(compiled.keys()):
            _, _analyzed, plan, plan_enabled = compiled[key]
            base = self.baseline[key]
            if bool(base["plan_enabled"]) != bool(plan_enabled):
                return HotDecision(
                    action="rebuild_required",
                    generation=self.generation,
                    revision=self.revision,
                    reason=f"plan/hot opt-in mode changed for `{key}`",
                    changed_files=changed,
                )
            if base["structural_digest"] != plan.structural_digest_hex:
                return HotDecision(
                    action="rebuild_required",
                    generation=self.generation,
                    revision=self.revision,
                    reason=f"structural/contract digest changed for `{key}`",
                    changed_files=changed,
                )
            if plan.default_sha256_hex != base["active_sha256"]:
                if not plan_enabled:
                    return HotDecision(
                        action="rebuild_required",
                        generation=self.generation,
                        revision=self.revision,
                        reason=f"template `{key}` uses pure compiled render without `hot`/`plan` opt-in",
                        changed_files=changed,
                    )
                to_update.append((key, plan, base))

        if not to_update:
            self.last_error = None
            self.last_diagnostics = []
            self.file_snapshot = current_files
            self._save_state("ok")
            return HotDecision(
                action="noop",
                generation=self.generation,
                revision=self.revision,
                reason="template edit produced identical literal bytecode",
                changed_files=changed,
            )

        # All affected templates are compatible markup-only edits!
        next_revision = self.revision + 1
        updated_names: list[str] = []
        for key, plan, base in to_update:
            base_default_bytes = bytes.fromhex(base["default_sha256"])
            sidecar_bytes = plan.encode_sidecar(
                generation=self.generation,
                revision=next_revision,
                base_default_sha256=base_default_bytes,
            )
            sidecar_path = self.sidecar_dir / safe_sidecar_filename(key)
            _atomic_write_bytes(sidecar_path, sidecar_bytes)
            base["active_sha256"] = plan.default_sha256_hex
            updated_names.append(key)

        self.revision = next_revision
        self.last_error = None
        self.last_diagnostics = []
        self.file_snapshot = current_files
        self._save_state("ok")

        return HotDecision(
            action="hot_swapped",
            generation=self.generation,
            revision=self.revision,
            reason=f"atomically updated {len(updated_names)} view sidecar(s) with zero Roc rebuild",
            updated_views=updated_names,
            changed_files=changed,
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="view_hot.py",
        description="Zero-rebuild view hot-reload coordinator for opt-in ViewPlan templates.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_text in [
        ("init", "Initialize baseline view contracts for the current code generation."),
        ("apply", "Classify template edits and atomically update dev sidecars if compatible."),
        ("sync", "Record a newly rebuilt code generation and prune stale sidecars."),
    ]:
        p = sub.add_parser(cmd_name, help=help_text)
        p.add_argument("--app-dir", required=True, type=pathlib.Path, help="Application directory.")
        p.add_argument("--sidecar-dir", required=True, type=pathlib.Path, help="Dev sidecar output directory.")
        p.add_argument(
            "--generation",
            type=int,
            default=0 if cmd_name == "init" else None,
            required=(cmd_name == "sync"),
            help="Active compiled code generation number.",
        )
        p.add_argument("--plan", "--hot", dest="force_plan", action="store_true", help="Enable plan mode for all templates.")
        p.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_status = sub.add_parser("status", help="Inspect persisted view hot-reload session state.")
    p_status.add_argument("--sidecar-dir", required=True, type=pathlib.Path, help="Dev sidecar directory.")
    p_status.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "status":
        state_file = args.sidecar_dir.resolve() / STATE_FILENAME
        if not state_file.is_file():
            out = {"ok": False, "error": "view hot-reload session not initialized"}
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(out["error"], file=sys.stderr)
            return EXIT_ERROR
        data = json.loads(state_file.read_text(encoding="utf-8"))
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            print(f"status={data.get('status')} generation={data.get('generation')} revision={data.get('revision')}")
        return EXIT_OK

    session = ViewHotSession(
        app_dir=args.app_dir,
        sidecar_dir=args.sidecar_dir,
        generation=args.generation if args.generation is not None else 0,
        force_plan=args.force_plan,
    )

    try:
        if args.command == "init":
            res = session.initialize(generation=args.generation)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"view_hot init ok: generation={res['generation']} views={len(res['views'])}")
            return EXIT_OK

        if args.command == "sync":
            session.load_state()
            res = session.on_generation_swapped(generation=args.generation)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"view_hot sync ok: generation={res['generation']} views={len(res['views'])}")
            return EXIT_OK

        if args.command == "apply":
            if not session.load_state():
                session.initialize(generation=args.generation if args.generation is not None else 0)
            decision = session.classify_and_apply(generation=args.generation)
            if args.json:
                print(json.dumps(decision.to_dict(), indent=2))
            else:
                if decision.action == "hot_swapped":
                    print(
                        f"view_hot swapped: gen={decision.generation} rev={decision.revision} "
                        f"views={','.join(decision.updated_views)}"
                    )
                elif decision.action == "noop":
                    print(f"view_hot noop: {decision.reason}")
                elif decision.action == "rebuild_required":
                    print(f"view_hot rebuild_required: {decision.reason}", file=sys.stderr)
                else:
                    print(f"view_hot error: {decision.error}", file=sys.stderr)
            if decision.action in ("hot_swapped", "noop"):
                return EXIT_OK
            if decision.action == "rebuild_required":
                return EXIT_REBUILD_REQUIRED
            return EXIT_ERROR
    except (views_mod.ViewError, ValueError, OSError) as exc:
        if getattr(args, "json", False):
            diags = [d.to_dict() for d in exc.diagnostics] if isinstance(exc, views_mod.ViewError) else []
            print(json.dumps({"ok": False, "error": str(exc), "diagnostics": diags}, indent=2))
        else:
            print(str(exc), file=sys.stderr)
        return EXIT_ERROR

    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
