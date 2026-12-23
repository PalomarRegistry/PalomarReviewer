"""Confidential text stays out of State, its packets and its artifacts (contract v3.1, C4 and C8)."""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import palomar_reviewer.cli as cli
import palomar_reviewer.private_bucket as private_bucket
from palomar_reviewer.errors import ReviewerError

SUBMISSION = "c0nf1d3nt1a1"
RUNS_URL = "https://github.com/PalomarRegistry/PalomarConfidentialRuns/actions/runs/202"
CANARY = "canary/secret-path/Main.lean: theorem private_lemma"
BUCKET_ENV = {
    private_bucket.ENDPOINT_ENV: "https://account.r2.cloudflarestorage.com",
    private_bucket.BUCKET_ENV: "palomar-confidential",
    private_bucket.ACCESS_KEY_ENV: "key-id",
    private_bucket.SECRET_KEY_ENV: "key-secret",
}


class FakeR2:
    """An `aws` CLI that keeps objects in a dict."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.calls: list[list[str]] = []

    def __call__(self, command, *, env, **_kwargs):
        self.calls.append(command)
        assert command[:3] == ["aws", "--endpoint-url", BUCKET_ENV[private_bucket.ENDPOINT_ENV]]
        assert env["AWS_SECRET_ACCESS_KEY"] == "key-secret"
        args = command[3:]
        option = lambda name: args[args.index(name) + 1]  # noqa: E731
        if args[:2] == ["s3api", "head-object"]:
            if option("--key") in self.objects:
                return subprocess.CompletedProcess(command, 0, "{}", "")
            return subprocess.CompletedProcess(
                command, 254, "", "An error occurred (404) when calling the HeadObject operation: Not Found"
            )
        if args[:2] == ["s3api", "put-object"]:
            self.objects[option("--key")] = Path(option("--body")).read_bytes()
            return subprocess.CompletedProcess(command, 0, "{}", "")
        if args[:2] == ["s3api", "get-object"]:
            if option("--key") not in self.objects:
                return subprocess.CompletedProcess(
                    command, 254, "", "An error occurred (NoSuchKey) when calling the GetObject operation"
                )
            Path(args[-1]).write_bytes(self.objects[option("--key")])
            return subprocess.CompletedProcess(command, 0, "{}", "")
        if args[:2] == ["s3api", "delete-object"]:
            self.objects.pop(option("--key"), None)
            return subprocess.CompletedProcess(command, 0, "{}", "")
        if args[:2] == ["s3", "presign"]:
            key = args[2].removeprefix("s3://palomar-confidential/")
            return subprocess.CompletedProcess(
                command, 0, f"https://r2.example/{key}?X-Amz-Expires={args[-1]}\n", ""
            )
        raise AssertionError(f"unexpected aws call {args}")


def confidential_record(**overrides):
    record = {
        "id": SUBMISSION,
        "visibility": "confidential",
        "repository": "canary-owner/canary-repo",
        "commit": "3" * 40,
        "status": "verification-reporting",
        "run": {"id": 202},
        "confidential": {"source_sha256": "e" * 64},
        "_blob_sha": "b1",
    }
    record.update(overrides)
    return record


def public_record():
    return {key: value for key, value in confidential_record().items()
            if key not in {"visibility", "confidential"}}


class BucketCase(unittest.TestCase):
    def setUp(self):
        self.r2 = FakeR2()
        cli._BUCKET.clear()
        cli._BUCKET.append(private_bucket.Bucket(BUCKET_ENV, runner=self.r2))
        self.addCleanup(cli._BUCKET.clear)

    def withdraw(self):
        self.r2.objects[private_bucket.tombstone_key(SUBMISSION)] = b'{"cleanup":"pending"}'


class BucketTests(BucketCase):
    def test_text_is_stored_under_the_submissions_prefix_by_digest(self):
        pointer = cli.confidential_bucket().store_text(SUBMISSION, {"error": CANARY})
        data = self.r2.objects[pointer["key"]]
        self.assertEqual(pointer["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(pointer["key"], f"conf/{SUBMISSION}/text/{pointer['sha256']}.json")
        self.assertIn(CANARY, data.decode())

    def test_a_missing_credential_fails_closed(self):
        with self.assertRaisesRegex(ReviewerError, "needs the private bucket"):
            private_bucket.Bucket({}, runner=self.r2)

    def test_an_unreadable_tombstone_fails_closed(self):
        def broken(command, **_kwargs):
            return subprocess.CompletedProcess(command, 255, "", "Could not connect to the endpoint URL")

        bucket = private_bucket.Bucket(BUCKET_ENV, runner=broken)
        with self.assertRaisesRegex(ReviewerError, "could not say"):
            bucket.withdrawn(SUBMISSION)

    def test_keys_name_only_a_well_formed_id(self):
        for bad in ("../x", "C0NF1D3NT1A1", ""):
            with self.subTest(bad=bad), self.assertRaises(ReviewerError):
                private_bucket.source_key(bad)


class ContentFreeStateTests(BucketCase):
    def failure(self):
        return {
            "phase": "verification",
            "run": {"id": 202, "url": RUNS_URL},
            "repair_draft": {"x": CANARY},
            "diagnostics": [{
                "owner": "palomar", "code": "palomar.workflow_incomplete", "stage": "build",
                "summary": CANARY, "explanation": CANARY, "next_action": CANARY,
                "location": CANARY, "retryable": True,
            }],
        }

    def test_a_confidential_failure_keeps_only_codes_and_its_alert_still_renders(self):
        record = confidential_record()
        failure = cli.redacted_confidential_failure(record, self.failure())
        self.assertNotIn(CANARY, json.dumps(failure))
        self.assertNotIn("repair_draft", failure)
        self.assertEqual(failure["diagnostics"][0], {
            "owner": "palomar", "code": "palomar.workflow_incomplete", "stage": "build", "retryable": True,
            "repairable": False,
        })
        stored = self.r2.objects[failure["text"]["key"]]
        self.assertIn(CANARY, stored.decode())
        self.assertEqual(failure["text"]["sha256"], hashlib.sha256(stored).hexdigest())
        outbox = cli.operator_notifications.queued_alerts(record, failure, queued_at="2026-11-20T10:00:00Z")
        stored = {**record, "failure": failure, "operator_alerts": outbox}
        message = cli.operator_notifications.alert_message(stored, outbox["items"][0])
        self.assertIn("palomar.workflow_incomplete", message)
        self.assertNotIn(CANARY, message)

    def test_a_redacted_diagnostic_is_never_given_the_public_alert(self):
        """A public record is held to the full diagnostic shape, as on main."""
        failure = cli.redacted_confidential_failure(confidential_record(), self.failure())
        public = public_record()
        outbox = cli.operator_notifications.queued_alerts(public, failure, queued_at="2026-11-20T10:00:00Z")
        with self.assertRaisesRegex(ReviewerError, "diagnostic summary is malformed"):
            cli.operator_notifications.alert_message(
                {**public, "failure": failure, "operator_alerts": outbox}, outbox["items"][0]
            )

    def test_error_strings_are_written_as_null_with_a_private_pointer(self):
        writes = []
        record = lambda _path, value, *_args, **_kwargs: writes.append(value)  # noqa: E731
        with mock.patch.object(cli, "put_state", side_effect=record):
            cli.advance_state(
                confidential_record(), "awaiting-review", "The automated review did not complete",
                review_error=CANARY, renderability_error=CANARY,
                registration_failure={"category": "transient", "detail": CANARY},
            )
        written = writes[-1]
        self.assertNotIn(CANARY, json.dumps(written))
        self.assertIsNone(written["review_error"])
        self.assertIsNone(written["renderability_error"])
        self.assertNotIn("detail", written["registration_failure"])
        self.assertEqual(written["confidential"]["source_sha256"], "e" * 64)
        pointer = written["confidential"]["error_text"]
        stored = self.r2.objects[pointer["key"]]
        # The status page trusts the pointer only if it hashes the stored bytes exactly.
        self.assertEqual(pointer["sha256"], hashlib.sha256(stored).hexdigest())
        self.assertEqual(pointer["key"], f"conf/{SUBMISSION}/text/{pointer['sha256']}.json")
        self.assertEqual(json.loads(stored)["review_error"], CANARY)

    def test_an_ingested_confidential_failure_writes_no_prose_to_state(self):
        """The whole ingest path, with the run's failure report quoting the source."""
        failure_report = {"stage": "build", "diagnostics": self.failure()["diagnostics"]}
        writes = []
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ, {"RUNNER_TEMP": directory}
        ), mock.patch.object(
            cli, "trusted_submission_run",
            return_value={"databaseId": 202, "attempt": 1, "url": RUNS_URL, "conclusion": "failure"},
        ), mock.patch.object(cli, "validate_workflow_commit_on_main"), mock.patch.object(
            cli, "download_mechanical_artifact", return_value=Path(directory) / "report.json",
        ) as download, mock.patch.object(cli, "load_json", return_value=failure_report), mock.patch.object(
            cli.workflow_recovery, "validate_execution_binding"
        ), mock.patch.object(
            cli, "validated_failure_report",
            return_value={"phase": "verification", "diagnostics": self.failure()["diagnostics"],
                          "repair_draft": {"x": CANARY}, "profile_version": 4},
        ), mock.patch.object(
            cli, "put_state", side_effect=lambda path, value, *_a, **_k: writes.append((path, value))
        ):
            root = Path(directory) / ".palomar-reviews"
            try:
                cli.ingest_failure_diagnostics(confidential_record(), root)
            except ReviewerError:
                pass
            self.assertFalse(download.call_args.args[2].is_relative_to(root))
        self.assertTrue(writes)
        for _path, value in writes:
            self.assertNotIn(CANARY, json.dumps(value))

    def renderability_error(self):
        return cli.SubmitterRenderabilityError(
            CANARY,
            diagnostics=[{
                "code": "challenge.anchor_unrenderable", "stage": "render", "owner": "submitter",
                "summary": CANARY, "explanation": CANARY, "next_action": CANARY,
                "location": {"path": CANARY, "line": 3}, "field": "project.name",
                "retryable": False, "repairable": True,
            }],
            run_id=202, run_url=RUNS_URL,
        )

    def test_a_confidential_renderability_failure_writes_no_prose_to_state(self):
        writes = []
        with mock.patch.object(
            cli, "put_state", side_effect=lambda _path, value, *_a, **_k: writes.append(value)
        ):
            cli.record_renderability_failure(
                confidential_record(status="awaiting-review"), self.renderability_error()
            )
        written = writes[-1]
        self.assertNotIn(CANARY, json.dumps(written))
        failure = written["failure"]
        self.assertEqual(failure["diagnostics"], [{
            "code": "challenge.anchor_unrenderable", "stage": "render", "owner": "submitter",
            "retryable": False, "repairable": False,
        }])
        stored = self.r2.objects[failure["text"]["key"]]
        self.assertEqual(failure["text"]["sha256"], hashlib.sha256(stored).hexdigest())
        self.assertIn(CANARY, json.loads(stored)["failure"]["diagnostics"][0]["summary"])

    def test_an_already_redacted_failure_is_stored_once(self):
        record = confidential_record()
        failure = cli.redacted_confidential_failure(record, self.failure())
        before = dict(self.r2.objects)
        fields = cli.redacted_confidential_fields(record, {"failure": failure})
        self.assertIs(fields["failure"], failure)
        self.assertEqual(self.r2.objects, before)

    def test_a_redacted_diagnostic_is_never_repairable(self):
        """State refuses `repairable: true` without a `field`, which redaction drops."""
        failure = self.failure()
        failure["diagnostics"][0].update(owner="submitter", repairable=True, field="project.name")
        redacted = cli.redacted_confidential_failure(confidential_record(), failure)
        self.assertNotIn("field", redacted["diagnostics"][0])
        self.assertIs(redacted["diagnostics"][0]["repairable"], False)

    def test_a_public_renderability_failure_is_unchanged(self):
        writes = []
        with mock.patch.object(
            cli, "put_state", side_effect=lambda _path, value, *_a, **_k: writes.append(value)
        ):
            cli.record_renderability_failure(
                {**public_record(), "status": "awaiting-review"}, self.renderability_error()
            )
        diagnostic = writes[-1]["failure"]["diagnostics"][0]
        self.assertEqual(diagnostic["summary"], CANARY)
        self.assertNotIn("text", writes[-1]["failure"])
        self.assertEqual(self.r2.calls, [])

    def test_public_error_strings_are_unchanged(self):
        writes = []
        record = lambda _path, value, *_args, **_kwargs: writes.append(value)  # noqa: E731
        with mock.patch.object(cli, "put_state", side_effect=record):
            cli.advance_state(public_record(), "awaiting-review", "note", review_error="plain text")
        self.assertEqual(writes[-1]["review_error"], "plain text")
        self.assertEqual(self.r2.calls, [])


class StaleTextTests(BucketCase):
    """A later success clears the confidential error text it replaces."""

    def advance(self, record, status, **fields):
        writes = []
        put = lambda _path, value, *_args, **_kwargs: writes.append(value) or "b2"  # noqa: E731
        with mock.patch.object(cli, "put_state", side_effect=put):
            return cli.advance_state(record, status, "note", **fields), writes

    def text_objects(self):
        return {key for key in self.r2.objects if key.startswith(f"conf/{SUBMISSION}/text/")}

    def test_a_review_that_succeeds_after_a_failure_clears_its_error_text(self):
        failed, _ = self.advance(confidential_record(), "awaiting-review", review_error=CANARY)
        pointer = failed["confidential"]["error_text"]
        self.assertEqual(self.text_objects(), {pointer["key"]})
        ready, writes = self.advance(failed, "review-ready", review_error=None, review_retry_after=None)
        self.assertNotIn("error_text", writes[-1]["confidential"])
        self.assertEqual(writes[-1]["confidential"]["source_sha256"], "e" * 64)
        self.assertIsNone(ready["review_error"])
        self.assertEqual(self.text_objects(), set())

    def test_clearing_one_error_keeps_the_others(self):
        failed, _ = self.advance(confidential_record(), "awaiting-review",
                                 review_error="review " + CANARY, renderability_error="render " + CANARY)
        first = failed["confidential"]["error_text"]
        ready, _ = self.advance(failed, "awaiting-review", review_error=None)
        second = ready["confidential"]["error_text"]
        self.assertNotEqual(second["key"], first["key"])
        self.assertEqual(self.text_objects(), {second["key"]})
        stored = json.loads(self.r2.objects[second["key"]])
        self.assertEqual(stored, {"renderability_error": "render " + CANARY})
        self.assertEqual(second["sha256"], hashlib.sha256(self.r2.objects[second["key"]]).hexdigest())

    def test_a_cleared_failure_deletes_its_text(self):
        failure = cli.redacted_confidential_failure(
            confidential_record(), ContentFreeStateTests.failure(None)
        )
        record = confidential_record(failure=failure)
        self.assertEqual(self.text_objects(), {failure["text"]["key"]})
        self.advance(record, "awaiting-review", failure=None)
        self.assertEqual(self.text_objects(), set())

    def test_a_write_that_loses_its_race_deletes_nothing(self):
        failed, _ = self.advance(confidential_record(), "awaiting-review", review_error=CANARY)
        with mock.patch.object(cli, "put_state", side_effect=ReviewerError("State changed")):
            with self.assertRaises(ReviewerError):
                cli.advance_state(failed, "review-ready", "note", review_error=None)
        self.assertEqual(self.text_objects(), {failed["confidential"]["error_text"]["key"]})

    def test_a_public_record_never_touches_the_bucket(self):
        self.advance(public_record(), "review-ready", review_error=None)
        self.assertEqual(self.r2.calls, [])


class PacketTests(BucketCase):
    def test_a_confidential_workspace_is_outside_the_uploaded_packet_directory(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ, {"RUNNER_TEMP": str(Path(directory) / "temp")}
        ):
            root = Path(directory) / "workspace" / ".palomar-reviews"
            work = cli.submission_workspace(root, SUBMISSION, confidential_record())
            self.assertFalse(work.is_relative_to(root))
            work.mkdir(parents=True)
            self.assertEqual(cli.submission_workspace(root, SUBMISSION), work)
            self.assertEqual(cli.submission_workspace(root, SUBMISSION, public_record()), root / SUBMISSION)

    def test_a_workspace_inside_the_packet_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(
            os.environ, {"RUNNER_TEMP": str(Path(directory) / ".palomar-reviews")}
        ), self.assertRaisesRegex(ReviewerError, "outside the uploaded work directory"):
            cli.submission_workspace(Path(directory) / ".palomar-reviews", SUBMISSION, confidential_record())

    def test_the_state_workflow_uploads_only_the_work_directory(self):
        """State's review-packet artifact is `.palomar-reviews/`, the default work directory."""
        args = cli.build_parser().parse_args(["auto"])
        self.assertEqual(Path(args.work_dir).name, ".palomar-reviews")


class LogTests(unittest.TestCase):
    def setUp(self):
        cli.confidential_mode._MASKED.clear()
        self.addCleanup(cli.confidential_mode._MASKED.clear)

    def test_a_confidential_records_source_is_masked_in_the_actions_log_once(self):
        masked = []
        record = confidential_record()
        for _ in range(2):
            cli.confidential_mode.withhold_from_logs(record, emit=masked.append)
        self.assertEqual(sorted(masked), sorted({
            "canary-owner/canary-repo", "canary-owner-canary-repo", "3" * 40, "3" * 12, "3" * 7,
        }))
        cli.confidential_mode.withhold_from_logs(public_record(), emit=masked.append)
        self.assertEqual(len(masked), 5)

    def test_reading_a_record_masks_it_before_anything_can_print_it(self):
        import contextlib
        import io

        output = io.StringIO()
        with mock.patch.object(cli, "state_json", return_value=confidential_record()), \
                contextlib.redirect_stdout(output):
            cli.submission_state(SUBMISSION)
        self.assertIn("::add-mask::canary-owner/canary-repo\n", output.getvalue())
        self.assertIn("::add-mask::" + "3" * 40 + "\n", output.getvalue())


class FailureLogTests(unittest.TestCase):
    def logged(self, record, error, message):
        import contextlib
        import io

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            cli.log_record_failure(record, "review", error, message)
        return output.getvalue()

    def test_a_confidential_failure_logs_only_the_id_the_step_and_the_class(self):
        error = ReviewerError(f"could not read {CANARY}")
        line = self.logged(confidential_record(), error, f"error: review of {SUBMISSION} failed: {error}")
        self.assertEqual(
            line, f"error: review of confidential submission {SUBMISSION} failed (ReviewerError)\n"
        )

    def test_an_unrecognized_visibility_is_logged_as_confidential(self):
        error = ValueError(CANARY)
        line = self.logged({**public_record(), "visibility": "secret"}, error, str(error))
        self.assertNotIn(CANARY, line)

    def test_a_public_failure_logs_exactly_what_it_always_did(self):
        error = ReviewerError(f"could not read {CANARY}")
        message = f"error: review of {SUBMISSION} failed: {error}"
        self.assertEqual(self.logged(public_record(), error, message), message + "\n")

    def test_a_failed_confidential_review_keeps_its_exception_out_of_the_log(self):
        """The whole `auto` handler, with an exception quoting the source."""
        import contextlib
        import io
        from types import SimpleNamespace

        record = confidential_record(status="awaiting-review")
        output = io.StringIO()
        with mock.patch.object(cli, "open_submissions", return_value=[record]), mock.patch.object(
            cli, "read_review_priority", return_value=([], None)
        ), mock.patch.object(
            cli, "submissions_needing_work", return_value=([record], [], [], [], [])
        ), mock.patch.object(
            cli, "begin_renderability_check", side_effect=ReviewerError(CANARY)
        ), mock.patch.object(cli, "recovery_state", return_value=None), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            cli.auto(SimpleNamespace(
                max_reviews=5, policy_ref="main", work_dir=".palomar-reviews", pass_seconds=7200,
                self_dispatch=False, dispatch_depth=0,
            ))
        self.assertNotIn(CANARY, output.getvalue())
        self.assertIn(f"review of confidential submission {SUBMISSION} failed (ReviewerError)",
                      output.getvalue())


class RegistrationSelectionTests(unittest.TestCase):
    def test_a_confidential_submission_is_never_selected_for_registration(self):
        consented = {"status": "review-ready", "registration_consent": True, "review_schema_version": 3}
        rows = [
            confidential_record(**consented),
            confidential_record(id="c0nf1d3nt1a2", registration_pr=7, **consented),
            {**public_record(), "id": "pub11pub11pu", **consented},
        ]
        with mock.patch.object(cli, "open_submissions", return_value=rows), mock.patch.object(
            cli, "_delivered_review_needs_rerun", return_value=False
        ):
            to_review, to_register, to_finalize, _exhausted, _cooling = cli.submissions_needing_work()
        self.assertEqual([row["id"] for row in to_register], ["pub11pub11pu"])
        self.assertEqual((to_review, to_finalize), ([], []))


class WithdrawalTests(BucketCase):
    def test_a_withdrawn_submission_is_left_out_of_the_pass_but_kept_queued(self):
        self.withdraw()
        records = {SUBMISSION: confidential_record(status="awaiting-review"), "pub11pub11pu": {
            **public_record(), "id": "pub11pub11pu", "status": "awaiting-review"}}
        with mock.patch.object(
            cli, "open_index", return_value={"open": list(records), "_blob_sha": "i1"}
        ), mock.patch.object(cli, "submission_states", return_value=records), mock.patch.object(
            cli, "_write_open_index"
        ) as write_index:
            selected = cli.open_submissions()
        self.assertEqual([record["id"] for record in selected], ["pub11pub11pu"])
        write_index.assert_not_called()

    def test_an_unreachable_bucket_skips_only_the_confidential_submission(self):
        cli._BUCKET.clear()
        records = {SUBMISSION: confidential_record(status="awaiting-review"), "pub11pub11pu": {
            **public_record(), "id": "pub11pub11pu", "status": "awaiting-review"}}
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
            cli, "open_index", return_value={"open": list(records), "_blob_sha": "i1"}
        ), mock.patch.object(cli, "submission_states", return_value=records), mock.patch.object(
            cli, "_write_open_index"
        ) as write_index:
            selected = cli.open_submissions()
        self.assertEqual([record["id"] for record in selected], ["pub11pub11pu"])
        write_index.assert_not_called()

    def test_nothing_is_written_for_a_withdrawn_submission(self):
        self.withdraw()
        with mock.patch.dict(os.environ, {"PALOMAR_ALLOW_STATE_WRITES": "1"}), mock.patch.object(
            cli, "gh"
        ) as gh:
            with self.assertRaisesRegex(ReviewerError, "withdrawn"):
                cli.advance_state(confidential_record(), "awaiting-review", "note")
            with self.assertRaisesRegex(ReviewerError, "withdrawn"):
                cli.store_confidential_text(confidential_record(), {"error": CANARY})
        gh.assert_not_called()
        self.assertEqual(
            [key for key in self.r2.objects if key.startswith("conf/")], []
        )

    def test_public_submissions_never_read_the_bucket(self):
        self.assertFalse(cli.confidential_withdrawn(public_record()))
        self.assertEqual(self.r2.calls, [])


if __name__ == "__main__":
    unittest.main()
