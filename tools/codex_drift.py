#!/usr/bin/env python3
"""Say when the pinned Codex stops fitting the production model or falls behind.

Three things are checked. The installed Codex must be the pinned release. Its
bundled model catalog must have an entry for the production model that the
release is new enough to use, because without one Codex runs the model on
fallback metadata: a different tool surface, request shape and set of defaults
from the ones the broker was derived from. And the newest stable release on
npm must not be more than a set number of minor versions ahead, so that a bump
is a small rederivation rather than a large one.

Each problem is printed as a GitHub Actions warning, and the exit status is 1
when there is any, so the scheduled workflow that runs this fails visibly.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "src" / "palomar_reviewer" / "engine.py"
REGISTRY = "https://registry.npmjs.org/@openai%2fcodex"
PRODUCTION_MODEL = "gpt-6.2-sol"
MAX_MINOR_LAG = 10
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def version(text: str) -> tuple[int, int, int]:
    found = VERSION.fullmatch(text.strip())
    if found is None:
        raise ValueError(f"not a stable release version: {text!r}")
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


def pinned_version(engine_source: str) -> str:
    found = re.search(r'^PINNED_CODEX_VERSION = "([^"]+)"$', engine_source, re.MULTILINE)
    if found is None:
        raise ValueError("engine.py states no PINNED_CODEX_VERSION")
    return found.group(1)


def installed_version(codex: str) -> str:
    found = subprocess.run(
        [codex, "--version"], capture_output=True, text=True, timeout=60, check=True
    )
    return found.stdout.strip()


def bundled_catalog(codex: str) -> list[dict[str, Any]]:
    """The model catalog compiled into `codex`, read with no user configuration."""
    with tempfile.TemporaryDirectory(dir=Path.home()) as home:
        found = subprocess.run(
            [codex, "debug", "models", "--bundled"],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
            env={"PATH": os.environ.get("PATH", ""), "HOME": home, "CODEX_HOME": home},
        )
    for line in found.stdout.splitlines():
        if line.startswith("{"):
            models = json.loads(line).get("models")
            if isinstance(models, list):
                return [model for model in models if isinstance(model, dict)]
    raise ValueError("codex debug models printed no catalog")


def latest_stable() -> str:
    with urllib.request.urlopen(REGISTRY, timeout=60) as response:
        document = json.load(response)
    return str(document["dist-tags"]["latest"])


def problems(
    *,
    pinned: str,
    installed: str,
    catalog: list[dict[str, Any]],
    model: str,
    latest: str | None,
    max_minor_lag: int,
) -> list[str]:
    found: list[str] = []
    if installed != f"codex-cli {pinned}":
        found.append(f"the installed Codex is {installed!r}, not the pinned {pinned}")
    entry = next((item for item in catalog if item.get("slug") == model), None)
    if entry is None:
        found.append(
            f"the installed Codex has no catalog entry for {model}, so it runs the model "
            "on fallback metadata; pin a release whose catalog has one"
        )
    else:
        minimum = entry.get("minimal_client_version")
        if isinstance(minimum, str) and version(minimum) > version(pinned):
            found.append(f"{model} needs Codex {minimum} or later and {pinned} is pinned")
    if latest is not None:
        newest, current = version(latest), version(pinned)
        if newest[0] != current[0] or newest[1] - current[1] > max_minor_lag:
            found.append(
                f"pinned Codex {pinned} is more than {max_minor_lag} minor releases behind "
                f"the latest stable {latest}"
            )
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--codex", default="codex", help="the installed pinned Codex")
    parser.add_argument("--model", default=PRODUCTION_MODEL)
    parser.add_argument("--max-minor-lag", type=int, default=MAX_MINOR_LAG)
    parser.add_argument(
        "--offline", action="store_true", help="skip the comparison with the npm registry"
    )
    args = parser.parse_args(argv)
    pinned = pinned_version(ENGINE.read_text(encoding="utf-8"))
    found = problems(
        pinned=pinned,
        installed=installed_version(args.codex),
        catalog=bundled_catalog(args.codex),
        model=args.model,
        latest=None if args.offline else latest_stable(),
        max_minor_lag=args.max_minor_lag,
    )
    for problem in found:
        print(f"::warning::{problem}")
    if not found:
        print(f"Pinned Codex {pinned} has catalog metadata for {args.model} and is current enough.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
