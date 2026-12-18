"""The durable copy of a reviewed mechanical report (decision 64).

GitHub deletes a public run's artifacts after 90 days. The State review job
keeps the report's bytes in the private bucket under their digest and records
that digest beside the review; registration trusts the copy only through it.
"""

import argparse
import datetime as dt
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_confidential_redaction import BUCKET_ENV, FakeR2

import palomar_reviewer.cli as cli
import palomar_reviewer.private_bucket as private_bucket
from palomar_reviewer.errors import ReviewerError

SUBMISSION = "a1b2c3d4e5f6"
RUN_URL = "https://github.com/PalomarRegistry/PalomarSubmission/actions/runs/101"
REPORT = b'{"schema_version": 3}\n'
DIGEST = hashlib.sha256(REPORT).hexdigest()
RECENT = (dt.datetime.now(dt.UTC) - dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")


def record(**overrides):
    return {
        "id": SUBMISSION,
        "status": "review-ready",
        "run": {"id": 101},
        "review_sha256": "c" * 64,
        "registration_consent_review_sha256": "c" * 64,
        "review_started_at": RECENT,
        cli.REPORT_BYTES_FIELD: DIGEST,
        "_blob_sha": "blob-1",
        **overrides,
    }


def expired():
    return cli.MechanicalReportExpired(f"Needs re-verification ({RUN_URL})", run_id=101, run_url=RUN_URL)


class BucketCase(unittest.TestCase):
    def setUp(self):
        self.r2 = FakeR2()
        cli._BUCKET.clear()
        cli._BUCKET.append(private_bucket.Bucket(BUCKET_ENV, runner=self.r2))
        self.addCleanup(cli._BUCKET.clear)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)


class BucketTests(BucketCase):
    def test_a_report_is_kept_under_the_digest_of_its_bytes(self):
        digest = cli.confidential_bucket().keep_report(REPORT)
        self.assertEqual(digest, DIGEST)
        self.assertEqual(self.r2.objects[f"verification-reports/{DIGEST}.json"], REPORT)

    def test_only_bytes_that_hash_to_the_digest_are_read_back(self):
        bucket = cli.confidential_bucket()
        destination = self.root / "report.json"
        self.assertFalse(bucket.kept_report(DIGEST, destination))
        self.r2.objects[private_bucket.report_key(DIGEST)] = b"{}"
        self.assertFalse(bucket.kept_report(DIGEST, destination))
        self.assertFalse(destination.exists())
        self.r2.objects[private_bucket.report_key(DIGEST)] = REPORT
        self.assertTrue(bucket.kept_report(DIGEST, destination))
        self.assertEqual(destination.read_bytes(), REPORT)

    def test_a_key_names_only_a_digest(self):
        for bad in ("../x", "C" * 64, "", None):
            with self.subTest(bad=bad), self.assertRaises(ReviewerError):
                private_bucket.report_key(bad)


class ReviewTimeTests(BucketCase):
    def workspace(self, report=REPORT, recorded=DIGEST):
        work = self.root / "work"
        work.mkdir()
        (work / "mechanical-report.json").write_bytes(report)
        (work / "mechanical-report-bytes-sha256").write_text(recorded + "\n")
        return work

    def test_the_review_job_keeps_the_reviewed_bytes(self):
        digest = cli.keep_mechanical_report_copy(record(), self.workspace())
        self.assertEqual(digest, DIGEST)
        self.assertEqual(self.r2.objects[private_bucket.report_key(DIGEST)], REPORT)

    def test_bytes_that_changed_since_download_are_not_kept(self):
        with self.assertRaisesRegex(ReviewerError, "no longer match"):
            cli.keep_mechanical_report_copy(record(), self.workspace(recorded="0" * 64))
        self.assertEqual(self.r2.objects, {})

    def test_confidential_and_correction_reports_are_not_kept(self):
        for state in (record(visibility="confidential"), record(registry_correction={"id": "x"})):
            with self.subTest(state=state):
                work = self.root / "work"
                if work.exists():
                    for path in work.iterdir():
                        path.unlink()
                    work.rmdir()
                self.assertIsNone(cli.keep_mechanical_report_copy(state, self.workspace()))
        self.assertEqual(self.r2.objects, {})
        self.assertEqual(self.r2.calls, [])

    def test_delivery_records_the_report_digest_beside_the_review(self):
        review = {"schema_version": 3, "submission_id": SUBMISSION, "outcome": "neutral"}
        state = {"id": SUBMISSION, "status": "reviewing", "events": [], "_blob_sha": "b"}
        with (
            mock.patch.object(cli, "put_state"),
            mock.patch.object(cli, "state_json", return_value=None),
        ):
            updated = cli.deliver_review(state, review, mechanical_report_bytes_sha256=DIGEST)
            cleared = cli.deliver_review({**state, cli.REPORT_BYTES_FIELD: "d" * 64}, review)
            with self.assertRaisesRegex(ReviewerError, "malformed"):
                cli.deliver_review(state, review, mechanical_report_bytes_sha256="nope")
        self.assertEqual(updated[cli.REPORT_BYTES_FIELD], DIGEST)
        # A review delivered without a copy must not inherit an earlier one's.
        self.assertIsNone(cleared[cli.REPORT_BYTES_FIELD])


class RegistrationFallbackTests(BucketCase):
    def recover(self, state):
        return cli.kept_mechanical_report(state, self.root / "mechanical-download")

    def test_the_kept_copy_is_used_when_it_matches_the_state_digest(self):
        self.r2.objects[private_bucket.report_key(DIGEST)] = REPORT
        kept = self.recover(record())
        self.assertEqual(kept.read_bytes(), REPORT)

    def test_a_missing_or_altered_copy_is_not_used(self):
        self.assertIsNone(self.recover(record()))
        other = b'{"schema_version": 4}\n'
        self.r2.objects[private_bucket.report_key(DIGEST)] = other
        self.assertIsNone(self.recover(record()))

    def test_a_copy_needs_the_state_digest_and_the_consented_review(self):
        self.r2.objects[private_bucket.report_key(DIGEST)] = REPORT
        for state in (
            record(**{cli.REPORT_BYTES_FIELD: None}),
            record(**{cli.REPORT_BYTES_FIELD: "not-a-digest"}),
            record(registration_consent_review_sha256="e" * 64),
            record(review_sha256=None),
        ):
            with self.subTest(state=state):
                self.assertIsNone(self.recover(state))

    def test_an_unreachable_bucket_falls_through(self):
        cli._BUCKET.clear()
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(self.recover(record()))

    def test_the_order_is_run_artifact_then_kept_copy_then_review_packet(self):
        state = {"id": SUBMISSION}
        with (
            mock.patch.object(cli, "trusted_verification_run", return_value={"databaseId": 101}),
            mock.patch.object(cli, "download_mechanical_artifact", side_effect=expired()),
            mock.patch.object(cli, "kept_mechanical_report", return_value=None) as kept,
            mock.patch.object(cli, "preserved_mechanical_report", side_effect=expired()) as packet,
        ):
            with self.assertRaises(cli.MechanicalReportExpired):
                cli.mechanical_report(state, self.root / "d")
            kept.assert_not_called()
            packet.assert_not_called()
            with self.assertRaises(cli.MechanicalReportExpired):
                cli.mechanical_report(state, self.root / "d", allow_preserved=True)
            kept.assert_called_once()
            packet.assert_called_once()

        path = self.root / "kept.json"
        path.write_text("{}")
        with (
            mock.patch.object(cli, "trusted_verification_run",
                              return_value={"databaseId": 101, "url": RUN_URL}),
            mock.patch.object(cli, "download_mechanical_artifact", side_effect=expired()),
            mock.patch.object(cli, "kept_mechanical_report", return_value=path),
            mock.patch.object(cli, "preserved_mechanical_report") as packet,
            mock.patch.object(cli, "validate_trusted_mechanical_artifact") as validate,
        ):
            report, url, _ = cli.mechanical_report(state, self.root / "d", allow_preserved=True)
            packet.assert_not_called()
            validate.assert_called_once()
        self.assertEqual((report, url), ({}, RUN_URL))


class KeepReportsTests(BucketCase):
    def args(self, **overrides):
        return argparse.Namespace(
            **{"submission": [], "limit": 50, "seconds": 600, "apply": True, **overrides}
        )

    def run_keep(self, states, args, *, report=REPORT, fresh=None):
        written = []

        def download(state, download_root, **kwargs):
            self.assertEqual(kwargs, {"allow_preserved": True, "require_consent": False})
            if isinstance(report, Exception):
                raise report
            download_root.mkdir(parents=True)
            (download_root / "mechanical-report.json").write_bytes(report)
            return {}, RUN_URL, {}

        def put(path, value, message, blob_sha=None):
            written.append((path, value, blob_sha))

        with (
            mock.patch.object(cli, "open_index", return_value={"open": list(states)}),
            mock.patch.object(cli, "submission_states", side_effect=lambda ids: {i: states[i] for i in ids}),
            mock.patch.object(cli, "submission_state",
                              side_effect=lambda i: dict(fresh if fresh is not None else states[i])),
            mock.patch.object(cli, "mechanical_report", side_effect=download) as reports,
            mock.patch.object(cli, "put_state", side_effect=put),
        ):
            status = cli.keep_reports(args)
        return status, written, reports

    def test_a_review_without_a_digest_gets_a_copy_then_the_digest(self):
        state = record(**{cli.REPORT_BYTES_FIELD: None})
        status, written, _ = self.run_keep({SUBMISSION: state}, self.args())
        self.assertEqual(status, 0)
        self.assertEqual(self.r2.objects[private_bucket.report_key(DIGEST)], REPORT)
        [(path, value, blob)] = written
        self.assertEqual(path, f"submissions/{SUBMISSION}/state.json")
        self.assertEqual(value[cli.REPORT_BYTES_FIELD], DIGEST)
        self.assertNotIn("events", value)
        self.assertEqual(blob, "blob-1")

    def test_only_unkept_public_reviews_are_considered_oldest_first(self):
        states = {
            "aaaaaaaaaaa1": record(id="aaaaaaaaaaa1", run={"id": 300}, **{cli.REPORT_BYTES_FIELD: None}),
            "aaaaaaaaaaa2": record(id="aaaaaaaaaaa2", run={"id": 200}, **{cli.REPORT_BYTES_FIELD: None}),
            "aaaaaaaaaaa3": record(id="aaaaaaaaaaa3"),  # already kept
            "aaaaaaaaaaa4": record(id="aaaaaaaaaaa4", visibility="confidential",
                                   **{cli.REPORT_BYTES_FIELD: None}),
            "aaaaaaaaaaa5": record(id="aaaaaaaaaaa5", status="awaiting-review",
                                   **{cli.REPORT_BYTES_FIELD: None}),
            "aaaaaaaaaaa6": record(id="aaaaaaaaaaa6", registry_correction={"id": "x"},
                                   **{cli.REPORT_BYTES_FIELD: None}),
            "aaaaaaaaaaa7": record(id="aaaaaaaaaaa7", status="registration-paused",
                                   **{cli.REPORT_BYTES_FIELD: None}),
        }
        _, written, reports = self.run_keep(states, self.args())
        order = [call.args[0]["id"] for call in reports.call_args_list]
        self.assertEqual(order, ["aaaaaaaaaaa2", "aaaaaaaaaaa1"])
        self.assertEqual(len(written), 2)

    def test_a_named_paused_record_is_considered(self):
        state = record(status="registration-paused", **{cli.REPORT_BYTES_FIELD: None})
        _, written, _ = self.run_keep({SUBMISSION: state}, self.args(submission=[SUBMISSION]))
        self.assertEqual(len(written), 1)

    def test_a_review_past_the_packet_horizon_costs_no_request(self):
        state = record(review_started_at="2026-01-01T00:00:00Z", **{cli.REPORT_BYTES_FIELD: None})
        status, written, reports = self.run_keep({SUBMISSION: state}, self.args())
        self.assertEqual(status, 0)
        reports.assert_not_called()
        self.assertEqual(written, [])

    def test_a_report_gone_everywhere_is_counted_not_failed(self):
        state = record(**{cli.REPORT_BYTES_FIELD: None})
        status, written, _ = self.run_keep({SUBMISSION: state}, self.args(), report=expired())
        self.assertEqual(status, 0)
        self.assertEqual(written, [])
        self.assertEqual(self.r2.objects, {})

    def test_a_record_that_moved_on_is_not_written(self):
        state = record(**{cli.REPORT_BYTES_FIELD: None})
        moved = record(review_sha256="d" * 64, **{cli.REPORT_BYTES_FIELD: None})
        status, written, _ = self.run_keep({SUBMISSION: state}, self.args(), fresh=moved)
        self.assertEqual(status, 0)
        self.assertEqual(written, [])

    def test_a_dry_run_lists_without_reading_or_writing(self):
        state = record(**{cli.REPORT_BYTES_FIELD: None})
        status, written, reports = self.run_keep({SUBMISSION: state}, self.args(apply=False))
        self.assertEqual(status, 0)
        reports.assert_not_called()
        self.assertEqual((written, self.r2.calls), ([], []))

    def test_the_limit_bounds_a_run(self):
        states = {
            f"bbbbbbbbbbb{n}": record(id=f"bbbbbbbbbbb{n}", run={"id": n},
                                      **{cli.REPORT_BYTES_FIELD: None})
            for n in range(1, 5)
        }
        _, written, _ = self.run_keep(states, self.args(limit=2))
        self.assertEqual(len(written), 2)


class HorizonTests(unittest.TestCase):
    def test_a_packet_older_than_ninety_days_is_past_recovery(self):
        now = dt.datetime(2026, 12, 18, tzinfo=dt.UTC)
        self.assertTrue(cli._report_recoverable({"review_started_at": "2026-09-21T02:11:40Z"}, now))
        self.assertFalse(cli._report_recoverable({"review_started_at": "2026-09-01T00:00:00Z"}, now))
        # Without a review start, the run artifact may still be alive.
        self.assertTrue(cli._report_recoverable({}, now))


if __name__ == "__main__":
    unittest.main()
