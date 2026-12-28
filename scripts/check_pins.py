#!/usr/bin/env python3
"""Verify shared private-dependency pins agree within this repo.

Standards round-2 (identical in all five Xibalba repos). The ecosystem
shares three private packages -- xibalba-auth0, xibalba-ontology and
integrity-sdk (from integrity-core) -- pinned by git rev in
[tool.uv.sources], CI env vars and render.yaml build commands. When the
same package is pinned at two revs in one repo, different services run
different identity/ontology code while looking identical from outside.

Fails (exit 1) when:
  * two files pin the same watched package at different revs,
  * a watched package is sourced from a moving branch (branch=...), or
  * a watched package is declared as a dependency but no [tool.uv.sources]
    entry anywhere in the repo pins it.

Path/wheel sources (sibling checkouts, vendored wheels) cannot be rev-
checked; they are reported as warnings, not failures. Local resolution
that is deliberate (integrity-core's own packages, shield's sibling SDK)
stays legal; silent drift does not.

Stdlib only. Usage: python3 scripts/check_pins.py [--root DIR]
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

WATCHED = {"xibalba-auth0", "xibalba-ontology", "integrity-sdk"}
SKIP_DIRS = {".venv", "node_modules", ".git", "__pycache__", "target", ".claude"}
SHA_RE = re.compile(r"\b[0-9a-f]{40}\b")
MOVING = {"main", "master", "head", "develop", "devel", "trunk"}


def norm(name: str) -> str:
    return name.lower().replace("_", "-").split("[")[0]


def direct_deps(data: dict) -> set[str]:
    names: set[str] = set()
    project = data.get("project", {})
    groups: list = list(project.get("dependencies", []) or [])
    for extra in (project.get("optional-dependencies", {}) or {}).values():
        groups.extend(extra or [])
    for extra in (data.get("dependency-groups", {}) or {}).values():
        groups.extend(x for x in (extra or []) if isinstance(x, str))
    for dep in groups:
        names.add(norm(dep))
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args()
    root = Path(args.root)

    failures: list[str] = []
    warnings: list[str] = []
    revs: dict[str, dict[str, set[str]]] = {w: {"rev": set(), "branch": set(), "path": set()} for w in WATCHED}
    rev_at: dict[str, dict[str, str]] = {w: {} for w in WATCHED}  # pkg -> rev -> first file
    declared: set[str] = set()

    for pyproject in sorted(root.rglob("pyproject.toml")):
        if any(part in SKIP_DIRS for part in pyproject.relative_to(root).parts):
            continue
        rel = pyproject.relative_to(root).as_posix()
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - a broken pyproject must fail loudly
            failures.append(f"{rel}: cannot parse ({exc})")
            continue
        declared |= direct_deps(data) & WATCHED
        sources = ((data.get("tool", {}) or {}).get("uv", {}) or {}).get("sources", {}) or {}
        for name, spec in sources.items():
            pkg = norm(name)
            if pkg not in WATCHED or not isinstance(spec, dict):
                continue
            if "rev" in spec:
                rev = str(spec["rev"])
                revs[pkg]["rev"].add(rev)
                rev_at[pkg].setdefault(rev, rel)
                if rev.lower() in MOVING:
                    failures.append(f"{rel}: {pkg} pinned to moving rev {rev!r}")
            elif "branch" in spec:
                revs[pkg]["branch"].add(str(spec["branch"]))
                failures.append(
                    f"{rel}: {pkg} sourced from branch {spec['branch']!r} "
                    "(unpinned - pin a rev)"
                )
            elif "path" in spec:
                revs[pkg]["path"].add(str(spec["path"]))
                warnings.append(f"{rel}: {pkg} via path {spec['path']} (local resolution, not rev-checked)")
            elif "git" in spec:
                failures.append(f"{rel}: {pkg} git source without rev/branch/tag: {spec}")

    # integrity-core / labelled refs in workflows, render and deploy specs
    # must agree with each other (and with pyproject revs where both exist).
    labelled: dict[str, dict[str, set[str]]] = {
        "integrity-core": {"rev": set()},
        "xibalba-ontology": {"rev": set()},
        "xibalba-auth0": {"rev": set()},
    }
    label_patterns = {
        "integrity-core": re.compile(
            r"INTEGRITY_CORE_REF:\s*([0-9a-f]{40})"
            r"|integrity-core\.git[^\n]*?\b([0-9a-f]{40})\b"
            r"|git -C ../integrity-core (?:fetch --depth 1 origin|checkout) ([0-9a-f]{40})"
        ),
        "xibalba-ontology": re.compile(r"XIBALBA_ONTOLOGY_REF:\s*([0-9a-f]{40})"),
        "xibalba-auth0": re.compile(r"XIBALBA_AUTH0_REF:\s*([0-9a-f]{40})"),
    }
    scan_files: list[Path] = []
    for pattern in ("render.yaml", ".github/workflows/*.yml", "deploy/**/*.yaml", "deploy/**/*.yml", "deploy/**/*.ref"):
        scan_files.extend(root.glob(pattern))
    for path in sorted(set(scan_files)):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pat in label_patterns.items():
            for match in pat.findall(text):
                groups = match if isinstance(match, tuple) else (match,)
                sha = next(g for g in groups if g)
                labelled[label]["rev"].add(sha)
                if label in WATCHED:
                    revs[label]["rev"].add(sha)
                    rev_at[label].setdefault(sha, rel)
        if path.name == "integrity-core.ref":
            for sha in SHA_RE.findall(text):
                labelled["integrity-core"]["rev"].add(sha)

    for pkg in sorted(WATCHED):
        if pkg in declared and not (revs[pkg]["rev"] or revs[pkg]["branch"] or revs[pkg]["path"]):
            failures.append(f"{pkg}: declared as a dependency but no [tool.uv.sources] entry pins it anywhere in this repo")
        if len(revs[pkg]["rev"]) > 1:
            detail = "; ".join(f"{rev} at {rev_at[pkg].get(rev, '?')}" for rev in sorted(revs[pkg]["rev"]))
            failures.append(f"{pkg}: conflicting rev pins ({detail})")

    if len(labelled["integrity-core"]["rev"]) > 1:
        failures.append(
            "integrity-core: conflicting commit pins across CI/render/deploy: "
            + ", ".join(sorted(labelled["integrity-core"]["rev"]))
        )

    print(f"check_pins: scanning {root}")
    for pkg in sorted(WATCHED):
        state = revs[pkg]
        bits = []
        if state["rev"]:
            bits.append("rev " + ", ".join(sorted(state["rev"])))
        if state["branch"]:
            bits.append("branch " + ", ".join(sorted(state["branch"])))
        if state["path"]:
            bits.append("path " + ", ".join(sorted(state["path"])))
        print(f"  {pkg}: {'; '.join(bits) if bits else '(not pinned here)'}")
    if labelled["integrity-core"]["rev"]:
        print(f"  integrity-core (CI/render): {', '.join(sorted(labelled['integrity-core']['rev']))}")
    for warning in warnings:
        print(f"  warn: {warning}")
    for failure in failures:
        print(f"  FAIL: {failure}", file=sys.stderr)
    if failures:
        print(f"check_pins: {len(failures)} failure(s)", file=sys.stderr)
        return 1
    print("check_pins: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
