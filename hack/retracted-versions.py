#!/usr/bin/env python3
"""Guards retracted-versions.yaml (the list installer's CI reads to refuse a pin).

installer's gate fails closed on a format error, so this checks the format strictly: the file
parses; `retracted` is a list; each entry has `version`, `charts`, `use` and `reason` and no
`versions:` key (bare `version:` only); every chart named is one this repo publishes
(helm/<dir>/Chart.yaml `name:`); version and use are bare semver; use != version; and, unless
--offline, both `version` and `use` resolve in the OCI registry for every chart named.

Run: python3 hack/retracted-versions.py [--offline] [--file PATH]
"""
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = "oci://ghcr.io/krateo-platformops/charts"
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def published_names():
    return {yaml.safe_load(f.read_text())["name"] for f in sorted(ROOT.glob("helm/*/Chart.yaml"))}


def resolves(chart, version):
    r = subprocess.run(["helm", "show", "chart", f"{REGISTRY}/{chart}", "--version", version],
                       capture_output=True, text=True)
    return r.returncode == 0 and f"version: {version}" in r.stdout


def main():
    offline = "--offline" in sys.argv
    path = pathlib.Path(sys.argv[sys.argv.index("--file") + 1]) if "--file" in sys.argv else ROOT / "retracted-versions.yaml"
    doc = yaml.safe_load(path.read_text())
    check(isinstance(doc, dict) and isinstance(doc.get("retracted"), list), "`retracted` is a list")
    names = published_names()
    check(len(names) > 0, f"this repo publishes charts: {sorted(names)}")
    for i, e in enumerate((doc or {}).get("retracted") or []):
        tag = f"entry {i} ({e.get('charts')} {e.get('version')})"
        check(set(e) >= {"version", "charts", "use", "reason"}, f"{tag}: has version, charts, use, reason")
        check("versions" not in e, f"{tag}: uses `version:` only, never `versions:`")
        check(isinstance(e.get("charts"), list) and bool(e["charts"]), f"{tag}: charts is a non-empty list")
        for c in e.get("charts") or []:
            check(c in names, f"{tag}: chart {c} is published by this repo")
        v, u = str(e.get("version", "")), str(e.get("use", ""))
        check(bool(SEMVER.match(v)) and bool(SEMVER.match(u)), f"{tag}: version and use are bare semver")
        check(v != u, f"{tag}: use differs from version")
        check(len(str(e.get("reason", "")).strip()) > 40, f"{tag}: reason says why")
        if not offline:
            for c in e.get("charts") or []:
                check(resolves(c, v), f"{tag}: {c} {v} is published (a retraction needs a real release)")
                check(resolves(c, u), f"{tag}: {c} {u} (the replacement) is published")
    print(f"\n{len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
