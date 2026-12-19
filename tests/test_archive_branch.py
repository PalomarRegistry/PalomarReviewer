import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import palomar_reviewer.cli as cli
from palomar_reviewer.errors import ReviewerError

ARCHIVE = "PalomarArchive/example--project--0123456789ab"
DEPENDENCY = "PalomarArchive/example--dependency--0123456789ab"
SOURCE_COMMIT = "1" * 40
OTHER_COMMIT = "2" * 40
DEPENDENCY_COMMIT = "3" * 40


def tag(identifier: str, version: int, commit: str) -> str:
    return f"refs/tags/palomar/{identifier}-v{version}/{commit}"


def record(
    identifier="PALOMAR-2026-08-01-000012", version=1, rows=None, registered_at="2026-08-01T00:00:00Z"
):
    if rows is None:
        rows = [
            ("example/project", SOURCE_COMMIT, ARCHIVE, version),
            ("example/dependency", DEPENDENCY_COMMIT, DEPENDENCY, version),
        ]
    return {
        "id": identifier,
        "version": version,
        "status": "registered",
        "registered_at": registered_at,
        "source": {"repository": "example/project", "commit": SOURCE_COMMIT},
        "provenance": {},
        "preservation": {
            "archive_owner": "PalomarArchive",
            "repositories": [
                {
                    "source_repository": source,
                    "commit": commit,
                    "fork_repository": archive,
                    "ref": tag(identifier, tagged_version, commit),
                }
                for source, commit, archive, tagged_version in rows
            ],
        },
    }


class FakeArchive:
    """GitHub's Git refs API for one repository, recording every write."""

    def __init__(self, refs):
        self.refs = dict(refs)
        self.writes = []

    def __call__(self, endpoint, *, method="GET", body=None, check=True):
        prefix = f"repos/{ARCHIVE}/git/"
        if method == "GET" and endpoint.startswith(prefix + "ref/"):
            ref = "refs/" + endpoint.removeprefix(prefix + "ref/")
            if ref in self.refs:
                payload = {"ref": ref, "object": {"type": "commit", "sha": self.refs[ref]}}
                return subprocess.CompletedProcess([], 0, json.dumps(payload), "")
            return subprocess.CompletedProcess([], 1, "", "gh: Not Found (HTTP 404)")
        self.writes.append((method, endpoint, body))
        if method == "POST" and endpoint == prefix + "refs":
            self.refs[body["ref"]] = body["sha"]
        elif method == "PATCH" and endpoint.startswith(prefix + "ref/"):
            self.refs["refs/" + endpoint.removeprefix(prefix + "ref/")] = body["sha"]
        else:
            raise AssertionError(f"unexpected call {method} {endpoint}")
        return subprocess.CompletedProcess([], 0, "{}", "")


class ArchiveBranchTargetTests(unittest.TestCase):
    def test_each_archive_repository_shows_the_submitted_source_first(self):
        identifier = "PALOMAR-2026-08-01-000012"
        same_network = record(
            rows=[
                ("aaa/fork-of-project", OTHER_COMMIT, ARCHIVE, 1),
                ("example/project", SOURCE_COMMIT, ARCHIVE, 1),
                ("example/dependency", DEPENDENCY_COMMIT, DEPENDENCY, 1),
            ]
        )
        self.assertEqual(
            cli.archive_branch_targets(same_network),
            {
                ARCHIVE: {"commit": SOURCE_COMMIT, "ref": tag(identifier, 1, SOURCE_COMMIT)},
                DEPENDENCY: {"commit": DEPENDENCY_COMMIT, "ref": tag(identifier, 1, DEPENDENCY_COMMIT)},
            },
        )

    def test_a_correction_shows_the_tag_of_the_version_it_corrects(self):
        corrected = record(version=3, rows=[("example/project", SOURCE_COMMIT, ARCHIVE, 2)])
        self.assertEqual(
            cli.archive_branch_targets(corrected)[ARCHIVE]["ref"],
            tag("PALOMAR-2026-08-01-000012", 2, SOURCE_COMMIT),
        )

    def test_a_tag_of_another_record_or_a_later_version_is_refused(self):
        foreign = record()
        foreign["preservation"]["repositories"][0]["ref"] = tag(
            "PALOMAR-2026-08-01-000013", 1, SOURCE_COMMIT
        )
        later = record(rows=[("example/project", SOURCE_COMMIT, ARCHIVE, 2)])
        mismatched = record()
        mismatched["preservation"]["repositories"][0]["commit"] = OTHER_COMMIT
        outside = record()
        outside["preservation"]["repositories"][0]["fork_repository"] = "someone/else"
        for name, value in (
            ("foreign", foreign),
            ("later", later),
            ("mismatched", mismatched),
            ("outside", outside),
        ):
            with self.subTest(name), self.assertRaisesRegex(ReviewerError, "malformed"):
                cli.archive_branch_targets(value)


class PointArchiveBranchTests(unittest.TestCase):
    ref = tag("PALOMAR-2026-08-01-000012", 1, SOURCE_COMMIT)

    def test_the_first_branch_is_created_at_the_tagged_commit(self):
        archive = FakeArchive({self.ref: SOURCE_COMMIT})
        self.assertEqual(cli.point_archive_branch(archive, ARCHIVE, SOURCE_COMMIT, self.ref), "created")
        self.assertEqual(
            archive.writes,
            [("POST", f"repos/{ARCHIVE}/git/refs", {"ref": "refs/heads/palomar", "sha": SOURCE_COMMIT})],
        )

    def test_a_later_registration_moves_the_branch(self):
        archive = FakeArchive({self.ref: SOURCE_COMMIT, "refs/heads/palomar": OTHER_COMMIT})
        self.assertEqual(cli.point_archive_branch(archive, ARCHIVE, SOURCE_COMMIT, self.ref), "moved")
        self.assertEqual(
            archive.writes,
            [("PATCH", f"repos/{ARCHIVE}/git/ref/heads/palomar", {"sha": SOURCE_COMMIT, "force": True})],
        )

    def test_a_branch_already_there_is_not_written(self):
        archive = FakeArchive({self.ref: SOURCE_COMMIT, "refs/heads/palomar": SOURCE_COMMIT})
        self.assertEqual(cli.point_archive_branch(archive, ARCHIVE, SOURCE_COMMIT, self.ref), "unchanged")
        self.assertEqual(archive.writes, [])

    def test_a_commit_not_under_its_tag_in_the_archive_is_never_shown(self):
        for name, refs in (
            ("missing", {}),
            ("different", {self.ref: OTHER_COMMIT}),
        ):
            archive = FakeArchive(refs)
            with self.subTest(name), self.assertRaisesRegex(ReviewerError, "does not hold"):
                cli.point_archive_branch(archive, ARCHIVE, SOURCE_COMMIT, self.ref)
            self.assertEqual(archive.writes, [])
        archive = FakeArchive({"refs/heads/main": SOURCE_COMMIT})
        with self.assertRaisesRegex(ReviewerError, "not a preservation tag"):
            cli.point_archive_branch(archive, ARCHIVE, SOURCE_COMMIT, "refs/heads/main")
        self.assertEqual(archive.writes, [])


class AdvanceArchiveBranchesTests(unittest.TestCase):
    def test_without_the_archive_credential_finalization_only_warns(self):
        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"PALOMAR_ARCHIVE_TOKEN": ""}),
            mock.patch.object(cli, "point_archive_branch") as point,
            contextlib.redirect_stdout(output),
        ):
            cli.advance_archive_branches(record())
        point.assert_not_called()
        self.assertIn("::warning::", output.getvalue())

    def test_one_failed_repository_does_not_stop_the_others_or_finalization(self):
        calls = []

        def point(_api, repository, commit, _ref):
            calls.append(repository)
            if repository == ARCHIVE:
                raise ReviewerError("boom")
            return "created"

        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"PALOMAR_ARCHIVE_TOKEN": "token"}),
            mock.patch.object(cli, "point_archive_branch", side_effect=point),
            mock.patch.object(cli, "_api_get", return_value={"default_branch": "main"}),
            contextlib.redirect_stdout(output),
        ):
            cli.advance_archive_branches(record())
        self.assertEqual(sorted(calls), sorted([ARCHIVE, DEPENDENCY]))
        self.assertIn(f"::warning::{ARCHIVE}: could not move", output.getvalue())
        self.assertIn(f"::warning::{DEPENDENCY}: default branch is 'main'", output.getvalue())


class BackfillTests(unittest.TestCase):
    def load_tool(self):
        path = Path(__file__).resolve().parents[1] / "tools" / "archive_branches.py"
        spec = importlib.util.spec_from_file_location("archive_branches", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_newest_registration_wins_for_each_archive_repository(self):
        tool = self.load_tool()
        older = record(registered_at="2026-08-01T00:00:00Z")
        newer = record(
            identifier="PALOMAR-2026-08-02-000001",
            registered_at="2026-08-02T00:00:00Z",
            rows=[("example/dependency", OTHER_COMMIT, DEPENDENCY, 1)],
        )
        with tempfile.TemporaryDirectory() as directory:
            entries = Path(directory) / "entries"
            entries.mkdir()
            for value in (older, newer):
                (entries / f"{value['id']}-v{value['version']}.json").write_text(json.dumps(value))
            targets = tool.newest_targets(Path(directory))
        self.assertEqual(targets[ARCHIVE.casefold()]["commit"], SOURCE_COMMIT)
        self.assertEqual(targets[DEPENDENCY.casefold()]["commit"], OTHER_COMMIT)
        self.assertEqual(targets[DEPENDENCY.casefold()]["entry"], "PALOMAR-2026-08-02-000001-v1")

    def test_the_backfill_is_a_dry_run_unless_asked_to_apply(self):
        tool = self.load_tool()
        repositories = [
            {"name": "public", "visibility": "PUBLIC", "isArchived": False, "isFork": False,
             "defaultBranchRef": None, "branch": None},
            {"name": "hidden", "visibility": "PRIVATE", "isArchived": False, "isFork": False,
             "defaultBranchRef": None, "branch": None},
        ]
        target = {"commit": SOURCE_COMMIT, "ref": tag("PALOMAR-2026-08-01-000012", 1, SOURCE_COMMIT),
                  "repository": "PalomarArchive/public", "order": (), "entry": "x"}
        output = io.StringIO()
        with (
            mock.patch.object(tool, "newest_targets", return_value={
                "palomararchive/public": target, "palomararchive/hidden": target}),
            mock.patch.object(tool, "archive_repositories", return_value=repositories),
            mock.patch.object(tool, "tag_commits", return_value={("public", target["ref"]): SOURCE_COMMIT}),
            mock.patch.object(tool, "operator_api") as api,
            mock.patch.object(cli, "point_archive_branch") as point,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(tool.main(["--database", "unused"]), 0)
        api.assert_not_called()
        point.assert_not_called()
        self.assertIn("skipped: not public: 1", output.getvalue())
        self.assertIn("plain: branch create: 1", output.getvalue())


if __name__ == "__main__":
    unittest.main()
