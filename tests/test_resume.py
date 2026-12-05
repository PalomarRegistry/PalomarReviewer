import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import palomar_reviewer.cli as cli
import palomar_reviewer.engine as engine_execution
import palomar_reviewer.resume as review_resume
from palomar_reviewer.errors import ReviewerError

SUBMISSION = "a1b2c3d4e5f6"
POLICY = "a" * 40
MECHANICAL = {"status": "pass", "source": {"repository": "example/project", "commit": "1" * 40}}
USAGE = {"usage_status": "recorded", "usage_reason": None, "turns": []}


def bound(**changes):
    value = review_resume.binding(
        policy_commit=POLICY,
        engine_identity="codex:gpt-5.6-sol",
        reasoning_effort="medium",
        mechanical=MECHANICAL,
    )
    value.update(changes)
    return value


class ResumeBindingTests(unittest.TestCase):
    def checkpoint(self, **binding_changes):
        return review_resume.document(
            SUBMISSION,
            bound=bound(**binding_changes),
            passes=[review_resume.entry(
                "metadata", prompt="prompt", schema={"type": "object"},
                result={"step": "metadata", "findings": []}, usage=USAGE,
            )],
            saved_at="2026-12-04T00:00:00Z",
        )

    def test_a_pass_is_reused_only_for_the_identical_request(self):
        usable = review_resume.usable_passes(
            self.checkpoint(), submission_id=SUBMISSION, bound=bound()
        )
        schema = {"type": "object"}
        self.assertIsNotNone(review_resume.reusable(usable, "metadata", prompt="prompt", schema=schema))
        self.assertIsNone(review_resume.reusable(usable, "metadata", prompt="prompt.", schema=schema))
        self.assertIsNone(review_resume.reusable(usable, "metadata", prompt="prompt", schema={}))
        self.assertIsNone(review_resume.reusable(usable, "classification", prompt="prompt", schema=schema))

    def test_any_binding_change_discards_the_whole_checkpoint(self):
        for field, value in [
            ("policy_commit", "b" * 40),
            ("engine_identity", "codex:other"),
            ("reasoning_effort", "high"),
            ("source_commit", "2" * 40),
            ("mechanical_sha256", "0" * 64),
        ]:
            with self.subTest(field=field):
                self.assertEqual(review_resume.usable_passes(
                    self.checkpoint(**{field: value}), submission_id=SUBMISSION, bound=bound(),
                ), {})
        self.assertEqual(review_resume.usable_passes(
            self.checkpoint(), submission_id="z9y8x7w6v5u4", bound=bound(),
        ), {})

    def test_a_malformed_or_synthesis_pass_discards_the_whole_checkpoint(self):
        checkpoint = self.checkpoint()
        checkpoint["passes"].append({**checkpoint["passes"][0], "step": "synthesis"})
        self.assertEqual(
            review_resume.usable_passes(checkpoint, submission_id=SUBMISSION, bound=bound()), {}
        )


class ResumeRunReviewTests(unittest.TestCase):
    rubric = {"steps": [{"id": "metadata"}, {"id": "literature_notability"}, {"id": "synthesis"}]}

    def run_review(
        self, directory, *, execute, saved=None, prompts=None, resume=True, rubric=None,
        wrapper=None,
    ):
        args = SimpleNamespace(
            submission=SUBMISSION, work_dir=directory, apply=False, policy_ref=None,
            engine="codex", model="gpt-5.6-sol", command=None, reasoning_effort="medium",
        )
        if resume:
            args.resume_passes = True
        work = Path(directory) / SUBMISSION
        work.mkdir(exist_ok=True)
        (work / "mechanical-report-url").write_text("https://example.test/report\n")
        prompts = prompts or {}
        # Python allows only twenty context managers in one statement.
        requests = contextlib.ExitStack()
        requests.enter_context(mock.patch.object(
            cli, "stopped_synthesis_schema", return_value={"type": "object", "stopped": True},
        ))
        requests.enter_context(mock.patch.object(
            engine_execution, "prompt_with_schema",
            side_effect=wrapper or (lambda prompt, schema: f"{prompt}\n{json.dumps(schema)}"),
        ))
        requests.enter_context(contextlib.redirect_stderr(io.StringIO()))
        requests.enter_context(contextlib.redirect_stdout(io.StringIO()))
        with (
            requests,
            mock.patch.object(
                cli, "prepare_workspace",
                return_value=(work, {"id": SUBMISSION}, MECHANICAL, POLICY),
            ),
            mock.patch.object(cli, "ensure_challenge_renderable"),
            mock.patch.object(cli, "materialize_challenge_libraries", return_value=[]),
            mock.patch.object(cli, "load_json", side_effect=[rubric or self.rubric, {}]),
            mock.patch.object(cli, "validate_current_review_contract"),
            mock.patch.object(cli, "prompt_layout", return_value=None),
            mock.patch.object(
                cli, "render_prompt",
                side_effect=lambda step, **_: prompts.get(step["id"], f"prompt {step['id']}"),
            ),
            mock.patch.object(cli, "pass_schema", return_value={"type": "object"}),
            mock.patch.object(cli, "state_json", return_value=saved),
            mock.patch.object(engine_execution, "execute", side_effect=execute) as engine,
            mock.patch.object(cli, "refuse_engine_credential"),
            mock.patch.object(cli, "validate_declaration_coverage"),
            mock.patch.object(cli, "validate_description_coverage"),
            mock.patch.object(cli, "validate_classification_coverage"),
            mock.patch.object(cli, "validate_synthesis_policy"),
            mock.patch.object(cli, "normalize_final", return_value={"schema_version": 3}),
            mock.patch.object(cli.jsonschema, "validate"),
        ):
            try:
                cli.run_review(args)
            finally:
                calls = [call.args[0] for call in engine.call_args_list]
                self.schemas = [call.kwargs["schema"] for call in engine.call_args_list]
        return work, calls

    @staticmethod
    def engine(fail_on=None, scores=None):
        def execute(prompt, **_):
            step = prompt.removeprefix("prompt ").splitlines()[0]
            if step == fail_on:
                raise engine_execution.EngineError("provider failed")
            if step == "synthesis":
                return {}, USAGE
            return {"step": step, "findings": [], "scores": (scores or {}).get(step, {})}, USAGE
        return execute

    def keep(self, directory):
        """What the failure path of an automatic pass would put in State."""
        with (
            mock.patch.object(cli, "state_json", return_value=None),
            mock.patch.object(cli, "put_state") as put,
            mock.patch.object(cli, "utc_now", return_value="2026-12-04T00:00:00Z"),
        ):
            cli.save_review_checkpoint({"id": SUBMISSION}, Path(directory))
        put.assert_called_once()
        path, checkpoint, _message = put.call_args.args
        self.assertEqual(path, f"submissions/{SUBMISSION}/review-checkpoint.json")
        return {**json.loads(json.dumps(checkpoint)), "_blob_sha": "blob"}

    def test_a_failed_review_resumes_from_its_completed_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ReviewerError):
                self.run_review(directory, execute=self.engine(fail_on="literature_notability"))
            saved = self.keep(directory)
            self.assertEqual([item["step"] for item in saved["passes"]], ["metadata"])

            work, calls = self.run_review(directory, execute=self.engine(), saved=saved)
            self.assertEqual(calls, ["prompt literature_notability", "prompt synthesis"])
            spend = json.loads((work / "spend.json").read_text())
            # The reused pass was paid for once, by the earlier attempt.
            self.assertEqual([item["step"] for item in spend["passes"]],
                             ["metadata", "literature_notability", "synthesis"])
            self.assertTrue((work / "review-checkpoint-blob").is_file())

    def test_a_changed_prompt_reruns_the_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ReviewerError):
                self.run_review(directory, execute=self.engine(fail_on="literature_notability"))
            saved = self.keep(directory)
            _work, calls = self.run_review(
                directory, execute=self.engine(), saved=saved,
                prompts={"metadata": "prompt metadata\nchanged context"},
            )
            self.assertNotIn("prompt metadata", calls)
            self.assertIn("prompt metadata\nchanged context", calls)

    def test_a_changed_request_wrapper_reruns_the_pass(self):
        # The text a reviewer release wraps around a pass's prompt is part of
        # what the engine answered, so changing it is a changed prompt.
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ReviewerError):
                self.run_review(directory, execute=self.engine(fail_on="literature_notability"))
            saved = self.keep(directory)
            _work, calls = self.run_review(
                directory, execute=self.engine(), saved=saved,
                wrapper=lambda prompt, schema: f"{prompt}\nReturn JSON for {json.dumps(schema)}",
            )
            self.assertEqual(
                calls, ["prompt metadata", "prompt literature_notability", "prompt synthesis"]
            )

    stopping_rubric = {
        "stop_after_mandatory_reject": True,
        "minimum_score": 3,
        "mandatory_reject_below_minimum": ["notability"],
        "steps": [
            {"id": "literature_notability", "score_keys": ["notability"]},
            {"id": "metadata", "score_keys": ["metadata"]},
            {"id": "synthesis"},
        ],
    }

    def test_a_stopped_review_resumes_into_the_same_stop(self):
        rejecting = {"literature_notability": {"notability": 1}}
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ReviewerError):
                self.run_review(
                    directory, rubric=self.stopping_rubric,
                    execute=self.engine(fail_on="synthesis", scores=rejecting),
                )
            saved = self.keep(directory)
            self.assertEqual(
                [item["step"] for item in saved["passes"]], ["literature_notability"]
            )

            _work, calls = self.run_review(
                directory, rubric=self.stopping_rubric, saved=saved,
                execute=self.engine(scores=rejecting),
            )
            # The reused notability check stops the review again: the skipped
            # check stays skipped and synthesis is asked for a rejection.
            self.assertEqual(calls, ["prompt synthesis"])
            self.assertEqual(self.schemas, [{"type": "object", "stopped": True}])

    def test_a_retry_never_reuses_a_check_past_a_new_mandatory_reject(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ReviewerError):
                self.run_review(
                    directory, rubric=self.stopping_rubric,
                    execute=self.engine(
                        fail_on="synthesis", scores={"literature_notability": {"notability": 4}},
                    ),
                )
            saved = self.keep(directory)
            self.assertEqual(
                [item["step"] for item in saved["passes"]], ["literature_notability", "metadata"]
            )

            # The notability check is asked again (its prompt changed) and now
            # rejects, so the saved metadata check is neither reused nor re-run.
            work, calls = self.run_review(
                directory, rubric=self.stopping_rubric, saved=saved,
                prompts={"literature_notability": "prompt literature_notability\nnew evidence"},
                execute=self.engine(scores={"literature_notability": {"notability": 1}}),
            )
            self.assertEqual(
                calls, ["prompt literature_notability\nnew evidence", "prompt synthesis"]
            )
            self.assertEqual(self.schemas[-1], {"type": "object", "stopped": True})
            spend = json.loads((work / "spend.json").read_text())
            self.assertEqual(
                [item["step"] for item in spend["passes"]], ["literature_notability", "synthesis"]
            )

    def test_an_explicit_review_neither_reads_nor_keeps_a_checkpoint(self):
        # Only the automatic pass sets resume_passes; an operator's
        # `palomar-review run` pays for a fresh review.
        with tempfile.TemporaryDirectory() as directory:
            work, calls = self.run_review(
                directory, execute=self.engine(), resume=False,
                saved={"schema_version": 1, "_blob_sha": "blob"},
            )
            self.assertEqual(len(calls), 3)
            self.assertFalse((work / review_resume.FILENAME).exists())
            self.assertFalse((work / "review-checkpoint-blob").exists())

    def test_a_confidential_review_keeps_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / SUBMISSION
            work.mkdir()
            (work / review_resume.FILENAME).write_text(json.dumps({"passes": [{}]}))
            with mock.patch.object(cli, "put_state") as put:
                cli.save_review_checkpoint(
                    {"id": SUBMISSION, "visibility": "confidential"}, Path(directory)
                )
            put.assert_not_called()

    def test_a_delivered_review_discards_the_checkpoint_it_read(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / SUBMISSION
            work.mkdir()
            (work / "review-checkpoint-blob").write_text("blob\n")
            with (
                mock.patch.dict(os.environ, {"PALOMAR_ALLOW_STATE_WRITES": "1"}),
                mock.patch.object(cli, "state_json", return_value={"_blob_sha": "blob"}),
                mock.patch.object(cli, "gh") as gh,
            ):
                cli.discard_review_checkpoint({"id": SUBMISSION}, Path(directory))
            command = gh.call_args.args[0]
            self.assertIn("DELETE", command)
            self.assertIn(
                f"repos/{cli.STATE_REPO}/contents/submissions/{SUBMISSION}/review-checkpoint.json",
                command,
            )
            self.assertIn("sha=blob", command)

    def test_keeping_a_checkpoint_never_replaces_the_review_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / SUBMISSION
            work.mkdir()
            (work / review_resume.FILENAME).write_text(json.dumps({"passes": [{"step": "x"}]}))
            with (
                mock.patch.object(cli, "state_json", side_effect=ReviewerError("HTTP 502")),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                cli.save_review_checkpoint({"id": SUBMISSION}, Path(directory))
            self.assertIn("could not keep the review checkpoint", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
