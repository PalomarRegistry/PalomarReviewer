"""The scheduled check that notices when pinned Codex drifts from the model."""

from __future__ import annotations

import shutil
import unittest
from pathlib import Path

from test_cli import UsesCapabilities

from palomar_reviewer import engine
from tools import codex_drift

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "codex-drift.yml"


class DriftTests(unittest.TestCase):
    PINNED = engine.PINNED_CODEX_VERSION
    ENTRY = {"slug": "gpt-6-sol", "minimal_client_version": "0.155.0"}

    def problems(self, **overrides):
        arguments = {
            "pinned": self.PINNED,
            "installed": f"codex-cli {self.PINNED}",
            "catalog": [self.ENTRY],
            "model": "gpt-6-sol",
            "latest": self.PINNED,
            "max_minor_lag": 10,
            **overrides,
        }
        return codex_drift.problems(**arguments)

    def test_the_script_reads_the_pin_the_engine_enforces(self):
        source = (ROOT / "src" / "palomar_reviewer" / "engine.py").read_text(encoding="utf-8")
        self.assertEqual(codex_drift.pinned_version(source), engine.PINNED_CODEX_VERSION)

    def test_a_current_pin_with_catalog_metadata_has_no_problem(self):
        self.assertEqual(self.problems(), [])
        major, minor, _patch = codex_drift.version(self.PINNED)
        self.assertEqual(self.problems(latest=f"{major}.{minor + 10}.3"), [])

    def test_each_kind_of_drift_is_named(self):
        major, minor, _patch = codex_drift.version(self.PINNED)
        for name, overrides, words in (
            ("another release installed", {"installed": "codex-cli 0.1.0"}, "not the pinned"),
            ("no catalog entry", {"catalog": [{"slug": "gpt-other"}]}, "fallback metadata"),
            (
                "a catalog entry for newer clients",
                {"catalog": [{**self.ENTRY, "minimal_client_version": f"{major}.{minor + 1}.0"}]},
                "or later",
            ),
            ("too far behind", {"latest": f"{major}.{minor + 11}.0"}, "minor releases behind"),
            ("a new major release", {"latest": f"{major + 1}.0.0"}, "minor releases behind"),
        ):
            with self.subTest(drift=name):
                (problem,) = self.problems(**overrides)
                self.assertIn(words, problem)

    def test_only_a_stable_version_is_read(self):
        for text in ("0.175.0-alpha.10", "latest", "1.2"):
            with self.subTest(version=text), self.assertRaises(ValueError):
                codex_drift.version(text)

    def test_the_check_is_scheduled_against_the_locked_runtime(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("schedule:", workflow)
        self.assertIn("npm ci", workflow)
        self.assertIn("--ignore-scripts", workflow)
        self.assertIn("tools/codex_drift.py", workflow)


class PinnedCatalogTests(UsesCapabilities, unittest.TestCase):
    def test_pinned_codex_has_its_own_metadata_for_the_production_model(self):
        self.require("codex")
        codex = shutil.which("codex")
        found = codex_drift.problems(
            pinned=engine.PINNED_CODEX_VERSION,
            installed=codex_drift.installed_version(codex),
            catalog=codex_drift.bundled_catalog(codex),
            model=codex_drift.PRODUCTION_MODEL,
            latest=None,
            max_minor_lag=codex_drift.MAX_MINOR_LAG,
        )
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
