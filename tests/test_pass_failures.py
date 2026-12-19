"""What a failed review pass says, where it says it, and what it keeps."""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import palomar_reviewer.cli as cli
import palomar_reviewer.engine as engine
from palomar_reviewer.errors import ReviewCheckError, ReviewerError, ReviewPassError

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["step"],
    "properties": {"step": {"type": "string", "enum": ["literature_notability"]}},
}
REFUSAL = "I'm sorry, but I can't help with that request."
TURN = {
    "input_tokens": 100,
    "cached_input_tokens": 20,
    "cache_write_input_tokens": 10,
    "output_tokens": 5,
    "reasoning_output_tokens": 2,
}


@contextlib.contextmanager
def fake_broker():
    handle = SimpleNamespace(
        base_url="http://127.0.0.1:4321/v1",
        capability="capability",
        summary={"schema_version": 1, "requests": 1, "refusals": {}},
        exit_status=0,
    )

    @contextlib.contextmanager
    def started(*, policy, upstream_key):
        yield handle

    with (
        mock.patch.object(engine, "require_pinned_codex"),
        mock.patch.object(engine.model_broker, "started_broker", started),
    ):
        yield handle


class OutputPrefixTests(unittest.TestCase):
    def test_the_prefix_is_one_printable_line_of_at_most_200_characters(self):
        text = "\n\n  ::error::first\tline\r\n\x1b[31mred\x1b[0m ‮evil‬ " + "x" * 500
        prefix = engine.output_prefix(text)
        self.assertLessEqual(len(prefix), 200)
        self.assertTrue(prefix.startswith("::error::first line [31mred [0m evil xxx"))
        self.assertTrue(all(character.isprintable() for character in prefix))
        self.assertEqual(engine.output_prefix(""), "")
        self.assertEqual(engine.output_prefix(" \n\t "), "")


class RefusalHeuristicTests(unittest.TestCase):
    def test_a_short_first_person_refusal_is_recognised(self):
        for text in (
            REFUSAL,
            "I’m sorry, but I can’t assist with this.",
            "Sorry, I cannot comply with this request.",
            "I won't help with breaking elliptic-curve discrete logarithms.",
            "I am unable to help with that.",
            "I'm not able to assist with this task.",
            "I must decline to review this submission.",
            "  \nI can't do that.\n",
        ):
            with self.subTest(text=text):
                self.assertTrue(engine.looks_like_refusal(text))

    def test_prose_json_and_long_answers_are_not_refusals(self):
        for text in (
            "",
            '{"summary": "I can\'t help noticing the bound is weak"}',
            '```json\n{"step": "x"}\n```',
            "[1, 2]",
            "Here is the result: the literature search found three papers.",
            "I cannot find the cited reference in the bibliography.",
            "I can't verify the second lemma without the build log.",
            "The theorem is due to Pollard.",
            "x" * 500 + " I can't help with that.",
            "I'm sorry, but I can't help with that. " + "Explanation. " * 200,
        ):
            with self.subTest(text=text[:60]):
                self.assertFalse(engine.looks_like_refusal(text))


class EnginePassFailureTests(unittest.TestCase):
    def run_codex(self, answers, *, exit_status=0, stderr="", raw_location=None):
        """Run one Codex pass whose successive final messages are `answers`."""
        prompts = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw" / "literature_notability.txt"
            events = json.dumps({"type": "turn.completed", "usage": TURN}) + "\n"
            remaining = list(answers)

            def completed(argv, **kwargs):
                prompts.append(kwargs["input_text"])
                output = raw.parent / ".literature_notability.txt.engine-output"
                answer = remaining.pop(0)
                if answer is not None:
                    (output / "message.txt").write_text(answer, encoding="utf-8")
                if exit_status:
                    raise engine.EngineProcessError(
                        "codex exec failed (7)",
                        exit_status=exit_status,
                        stdout=events,
                        stderr=stderr,
                        detail=stderr.strip(),
                    )
                return SimpleNamespace(stdout=events)

            with (
                mock.patch.object(
                    engine, "isolated_command", side_effect=lambda _engine, argv, **_kwargs: argv
                ),
                mock.patch.object(engine, "_run", side_effect=completed),
                fake_broker(),
            ):
                try:
                    outcome = engine.execute(
                        "review this",
                        engine="codex",
                        command=None,
                        model="gpt-test",
                        cwd=root,
                        schema=SCHEMA,
                        raw_path=raw,
                        schema_in_prompt=True,
                        step="literature_notability",
                        raw_location=raw_location,
                    )
                except engine.PassFailure as error:
                    outcome = error
            files = {
                path.relative_to(raw.parent).as_posix(): path.read_text(encoding="utf-8")
                for path in raw.parent.rglob("*")
                if path.is_file()
            }
        return outcome, prompts, files

    def test_one_retry_turns_a_prose_answer_into_the_json_object(self):
        (result, usage), prompts, files = self.run_codex(
            ['Here is my answer: {"step": "literature_notability"}', '{"step": "literature_notability"}']
        )
        self.assertEqual(result, {"step": "literature_notability"})
        self.assertEqual(len(prompts), 2)
        request = engine.prompt_with_schema("review this", SCHEMA)
        # The retry repeats the request unchanged, so it shares its cached prefix.
        self.assertTrue(prompts[1].startswith(request))
        follow_up = prompts[1][len(request):]
        self.assertIn("Here is my answer", follow_up)
        self.assertIn("Return only the JSON object", follow_up)
        # Both attempts were billed, so both are accounted.
        self.assertEqual(usage["turns"], [TURN])
        self.assertEqual(usage["rejected_attempts"][0]["turns"], [TURN])
        self.assertEqual(files["literature_notability.txt"], '{"step": "literature_notability"}')
        self.assertIn("Here is my answer", files["literature_notability.rejected.txt"])
        self.assertIn("literature_notability.rejected.events.jsonl", files)
        self.assertIn("literature_notability.events.jsonl", files)
        self.assertIn(".literature_notability.rejected.txt.engine-output/message.txt", files)

    def test_a_json_answer_is_not_retried(self):
        (_result, usage), prompts, _files = self.run_codex(['{"step": "literature_notability"}'])
        self.assertEqual(len(prompts), 1)
        self.assertNotIn("rejected_attempts", usage)

    def test_a_refusal_after_the_retry_is_its_own_class(self):
        error, prompts, files = self.run_codex(
            [REFUSAL, REFUSAL], raw_location="in artifact review-packets-9 at x/raw/y.txt"
        )
        self.assertIsInstance(error, engine.PassFailure)
        self.assertEqual(len(prompts), 2)
        self.assertEqual(
            error.as_dict(),
            {
                "class": "engine_refusal",
                "step": "literature_notability",
                "engine": "codex:gpt-test",
                "reason": "review engine did not return a JSON object, and its answer reads as a refusal",
                "exit_status": 0,
                "output_length": len(REFUSAL),
                "output_prefix": REFUSAL,
                "raw_location": "in artifact review-packets-9 at x/raw/y.txt",
                "retried": True,
            },
        )
        self.assertEqual(
            str(error),
            "engine_refusal: the literature_notability pass failed, after one retry asking for only "
            "the JSON object: review engine did not return a JSON object, and its answer reads as "
            f"a refusal (engine codex:gpt-test, exit 0, output {len(REFUSAL)} characters, "
            "raw output in artifact review-packets-9 at x/raw/y.txt)",
        )
        # The text is the model's: it is an attribute, never part of str().
        self.assertNotIn("sorry", str(error))
        self.assertEqual(files["literature_notability.txt"], REFUSAL)
        self.assertEqual(files["literature_notability.rejected.txt"], REFUSAL)

    def test_prose_that_is_not_a_refusal_is_an_engine_fault(self):
        error, _prompts, _files = self.run_codex(["The literature is thin.", ""])
        self.assertEqual(error.error_class, "engine_fault")
        self.assertIn("did not return a JSON object", str(error))
        self.assertEqual(error.output_length, 0)
        self.assertEqual(error.output_prefix, "")

    def test_a_schema_mismatch_names_the_pass_and_keeps_the_output(self):
        error, prompts, files = self.run_codex(['{"step": "metadata"}'])
        self.assertEqual(len(prompts), 1)
        self.assertEqual(error.error_class, "engine_fault")
        self.assertIn("did not match the required schema (enum)", str(error))
        self.assertIn("output 20 characters", str(error))
        self.assertIn("raw output at ", str(error))
        self.assertNotIn("metadata", str(error))
        self.assertEqual(files["literature_notability.txt"], '{"step": "metadata"}')

    def test_a_failed_codex_process_keeps_what_it_wrote(self):
        error, _prompts, files = self.run_codex(
            ["partial answer"], exit_status=7, stderr="provider unavailable\n"
        )
        self.assertEqual(error.exit_status, 7)
        self.assertEqual(error.output_length, len("partial answer"))
        self.assertEqual(
            str(error),
            "engine_fault: the literature_notability pass failed: codex exec failed (7) "
            "(engine codex:gpt-test, exit 7, output 14 characters, raw output "
            f"{error.raw_location}): provider unavailable",
        )
        self.assertEqual(files["literature_notability.txt"], "partial answer")
        self.assertEqual(files["literature_notability.stderr.txt"], "provider unavailable\n")
        self.assertIn("literature_notability.events.jsonl", files)

    def test_a_retry_that_fails_leaves_no_stale_answer_in_the_raw_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw" / "metadata.txt"
            calls = []

            def completed(argv, **kwargs):
                calls.append(argv)
                if len(calls) == 1:
                    return SimpleNamespace(stdout="Here is the review.")
                raise engine.EngineProcessError("reviewer failed (3)", exit_status=3, stderr="boom")

            with (
                mock.patch.object(
                    engine, "isolated_command", side_effect=lambda _engine, argv, **_kwargs: argv
                ),
                mock.patch.object(engine, "_run", side_effect=completed),
                self.assertRaises(engine.PassFailure) as raised,
            ):
                engine.execute(
                    "prompt", engine="command", command="reviewer", model=None, cwd=root,
                    schema={"type": "object"}, raw_path=raw,
                )
            self.assertFalse(raw.exists())
            self.assertEqual((raw.parent / "metadata.rejected.txt").read_text(), "Here is the review.")
            self.assertEqual((raw.parent / "metadata.stderr.txt").read_text(), "boom")
        error = raised.exception
        self.assertTrue(error.retried)
        self.assertEqual(error.exit_status, 3)
        self.assertEqual(
            str(error),
            "engine_fault: the metadata pass failed, after one retry asking for only the JSON object: "
            "reviewer failed (3) (engine command, exit 3, no output, raw output not kept)",
        )

    def test_a_failed_process_with_no_final_message_says_so(self):
        error, _prompts, files = self.run_codex([None], exit_status=7, stderr="boom")
        self.assertIsNone(error.output_length)
        self.assertIsNone(error.raw_location)
        self.assertIn("no output, raw output not kept", str(error))
        self.assertNotIn("literature_notability.txt", files)
        self.assertEqual(files["literature_notability.stderr.txt"], "boom")

    def test_a_timed_out_command_keeps_its_partial_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw" / "metadata.txt"
            timeout = subprocess.TimeoutExpired(["engine"], 7200, output=b'{"partial', stderr=b"")
            with (
                mock.patch.object(
                    engine, "isolated_command", side_effect=lambda _engine, argv, **_kwargs: argv
                ),
                mock.patch.object(engine.subprocess, "run", side_effect=timeout),
                self.assertRaises(engine.PassFailure) as raised,
            ):
                engine.execute(
                    "prompt",
                    engine="command",
                    command="reviewer",
                    model=None,
                    cwd=root,
                    schema={"type": "object"},
                    raw_path=raw,
                )
            self.assertEqual(raw.read_text(encoding="utf-8"), '{"partial')
        error = raised.exception
        self.assertIsNone(error.exit_status)
        self.assertEqual(error.step, "metadata")
        self.assertEqual(error.engine, "command")
        self.assertIn("timed out after 7200 seconds", str(error))
        self.assertIn("no exit status, output 9 characters", str(error))


class CliPassErrorTests(unittest.TestCase):
    def failure(self, output, **overrides):
        values = {
            "step": "literature_notability",
            "engine": "codex:gpt-6-sol",
            "error_class": "engine_refusal",
            "exit_status": 0,
            "output": output,
            "raw_location": "in artifact review-packets-1 at pi/raw/literature_notability.txt",
        }
        values.update(overrides)
        return engine.PassFailure("review engine did not return a JSON object", **values)

    def test_the_error_quotes_the_prefix_and_its_summary_does_not(self):
        error = cli.review_pass_error(self.failure(REFUSAL + "\n" + "y" * 400))
        self.assertIsInstance(error, ReviewPassError)
        self.assertEqual(error.error_class, "engine_refusal")
        self.assertEqual(error.step, "literature_notability")
        self.assertEqual(
            str(error),
            "engine_refusal: the literature_notability pass failed: review engine did not return "
            f"a JSON object (engine codex:gpt-6-sol, exit 0, output {len(REFUSAL) + 401} characters, "
            "raw output in artifact review-packets-1 at pi/raw/literature_notability.txt); output begins: "
            + json.dumps((REFUSAL + " " + "y" * 400)[:200]),
        )
        self.assertNotIn("sorry", error.summary)
        self.assertTrue(str(error).startswith(error.summary))

    def test_a_prefix_holding_a_credential_or_credit_message_is_withheld(self):
        for output, note in (
            ("key sk-" + "a" * 30, "it matches a credential"),
            ("You have no credits remaining.", "it quotes a provider credit message"),
            ("Your credit balance exhausted", "it quotes a provider credit message"),
        ):
            with self.subTest(output=output):
                error = cli.review_pass_error(self.failure(output))
                self.assertIn(f"output prefix withheld: {note}", str(error))
                self.assertNotIn(output, str(error))
                # Model text cannot make the auto pass treat this as an outage.
                self.assertFalse(cli.credit_exhausted_error(str(error)))
        self.assertIn("output is empty", str(cli.review_pass_error(self.failure(""))))

    def test_an_engine_diagnostic_follows_the_summary(self):
        failure = self.failure(
            None, error_class="engine_fault", exit_status=1,
            detail="You have no credits remaining", raw_location=None,
        )
        error = cli.review_pass_error(failure)
        self.assertIn("exit 1, no output, raw output not kept); detail: You have no credits", str(error))
        # The provider's own refusal still reads as the outage it is.
        self.assertTrue(cli.credit_exhausted_error(str(error)))

    def test_the_raw_output_location_names_the_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "pi51d2r5t107" / "raw" / "literature_notability.txt"
            cases = (
                ({"GITHUB_RUN_ID": "50499918662",
                  "GITHUB_WORKFLOW_REF": "PalomarRegistry/PalomarSubmissionState/.github/workflows/"
                                         "reviewer.yml@refs/heads/main"},
                 "in artifact review-packets-50499918662 at pi51d2r5t107/raw/literature_notability.txt"),
                ({"GITHUB_RUN_ID": "7",
                  "GITHUB_WORKFLOW_REF": "PalomarRegistry/PalomarSubmissionState/.github/workflows/"
                                         "reviewer-canary.yml@refs/heads/main"},
                 "in artifact reviewer-canary-7 at pi51d2r5t107/raw/literature_notability.txt"),
                ({}, f"at {raw}"),
            )
            for environment, expected in cases:
                with self.subTest(environment=environment):
                    with mock.patch.dict(cli.os.environ, environment, clear=True):
                        self.assertEqual(cli.raw_output_location(root, raw), expected)
            with tempfile.TemporaryDirectory() as elsewhere:
                self.assertEqual(
                    cli.raw_output_location(root, Path(elsewhere) / "raw" / "x.txt"),
                    "in the runner's confidential workspace only (never uploaded)",
                )

    def test_a_confidential_log_gets_the_summary_and_never_the_prefix(self):
        error = cli.review_pass_error(self.failure(REFUSAL))
        message = f"error: review of c0nf1dent1al failed: {error}"
        for record, expected, absent in (
            ({"id": "pub1icrec0rd", "visibility": "public"}, message, None),
            ({"id": "c0nf1dent1al", "visibility": "confidential"},
             "error: review of confidential submission c0nf1dent1al failed (ReviewPassError): "
             + error.summary, "sorry"),
        ):
            with self.subTest(visibility=record["visibility"]):
                printed = io.StringIO()
                cli.log_record_failure(record, "review", error, message, file=printed)
                self.assertEqual(printed.getvalue().strip(), expected)
                if absent:
                    self.assertNotIn(absent, printed.getvalue())

    def test_a_rejected_attempt_is_its_own_spend_entry(self):
        rejected = {"usage_status": "recorded", "turns": [TURN]}
        usage = {"usage_status": "recorded", "turns": [TURN], "rejected_attempts": [rejected]}
        self.assertEqual(
            cli.pass_spend("metadata", usage),
            [
                {"step": "metadata", "attempt": "rejected", **rejected},
                {"step": "metadata", "usage_status": "recorded", "turns": [TURN]},
            ],
        )
        self.assertEqual(cli.pass_spend("metadata", {"turns": []}), [{"step": "metadata", "turns": []}])


class CoverageDetailTests(unittest.TestCase):
    STEP = {"id": "statement_alignment", "requires_declaration_coverage": True}

    def mechanical(self, theorems, definitions=()):
        return {"comparator": {"theorem_names": list(theorems), "definition_names": list(definitions)}}

    def test_a_coverage_failure_gives_counts_and_names(self):
        mechanical = self.mechanical(["A.one", "A.two", "A.three"], ["D.def"])
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_declaration_coverage(
                {"declarations_checked": ["A.one", "A.three", "D.def", "Z.extra"]}, self.STEP, mechanical
            )
        error = raised.exception
        self.assertEqual(
            error.reason,
            "statement_alignment declaration coverage must exactly match every Comparator-selected "
            "theorem and definition, in configuration order: expected 4 declarations, returned 4; "
            "1 missing, 1 extra",
        )
        self.assertEqual(error.detail, "missing: A.two; extra: Z.extra")
        self.assertIn("declaration coverage must exactly match", str(error))

    def test_order_repeats_and_long_lists_are_described(self):
        mechanical = self.mechanical(["A", "B"])
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_declaration_coverage({"declarations_checked": ["B", "A"]}, self.STEP, mechanical)
        self.assertTrue(raised.exception.reason.endswith(
            "expected 2 declarations, returned 2; 0 missing, 0 extra; the same names in a different order"
        ))
        self.assertIsNone(raised.exception.detail)
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_declaration_coverage(
                {"declarations_checked": ["A", "B", "B"]}, self.STEP, mechanical
            )
        self.assertTrue(raised.exception.reason.endswith("0 missing, 0 extra, 1 repeated"))
        expected = [f"N{index}" for index in range(8)]
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_declaration_coverage(
                {"declarations_checked": None}, self.STEP, self.mechanical(expected)
            )
        self.assertTrue(raised.exception.reason.endswith("expected 8 declarations, returned no list"))
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_declaration_coverage(
                {"declarations_checked": []}, self.STEP, self.mechanical(expected)
            )
        self.assertEqual(raised.exception.detail, "missing: N0, N1, N2, N3, N4 and 3 more")

    def test_classification_and_description_coverage_give_counts_too(self):
        step = {"id": "classification", "requires_classification_coverage": True}
        mechanical = {"classification": {"arxiv": [{"code": "math.NT"}], "msc2020": [{"code": "11G05"}]}}
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_classification_coverage({"codes_checked": ["arxiv:math.NT"]}, step, mechanical)
        self.assertIn("expected 2 codes, returned 1; 1 missing, 0 extra", raised.exception.reason)
        self.assertEqual(raised.exception.detail, "missing: msc2020:11G05")
        step = {"id": "statement_alignment", "requires_description_coverage": True}
        with self.assertRaises(ReviewCheckError) as raised:
            cli.validate_description_coverage(
                {"description_coverage": []}, step, self.mechanical(["A"])
            )
        self.assertIn("expected 1 declarations, returned 0; 1 missing", raised.exception.reason)


class RunReviewPassFailureTests(unittest.TestCase):
    """A failed pass leaves `run_review` as a `ReviewPassError`."""

    def run_review(self, execute, *, rubric_step, mechanical=None, visibility_root=None):
        args = SimpleNamespace(
            submission="a1b2c3d4e5f6",
            work_dir=None,
            apply=False,
            policy_ref=None,
            engine="codex",
            model="gpt-6-sol",
            command=None,
            reasoning_effort=None,
        )
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / args.submission
            work.mkdir()
            args.work_dir = directory
            with (
                mock.patch.dict(cli.os.environ, {"GITHUB_RUN_ID": "42", "GITHUB_WORKFLOW_REF": ""}),
                mock.patch.object(cli, "queue", return_value=[]),
                mock.patch.object(
                    cli,
                    "prepare_workspace",
                    return_value=(work, {"id": args.submission}, mechanical or {"status": "pass"}, "a" * 40),
                ),
                mock.patch.object(cli, "ensure_challenge_renderable"),
                mock.patch.object(
                    cli, "load_json", side_effect=[{"steps": [rubric_step, {"id": "synthesis"}]}, {}]
                ),
                mock.patch.object(cli, "validate_current_review_contract"),
                mock.patch.object(cli, "materialize_challenge_libraries", return_value=[]),
                mock.patch.object(cli, "render_prompt", return_value="review prompt"),
                mock.patch.object(cli, "pass_schema", return_value={"type": "object"}),
                mock.patch.object(cli, "without_non_blocking_failure", side_effect=lambda r, *_: r),
                mock.patch.object(engine, "identity", return_value="codex:gpt-6-sol"),
                mock.patch.object(engine, "execute", side_effect=execute),
                contextlib.redirect_stderr(io.StringIO()),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaises(ReviewerError) as raised,
            ):
                cli.run_review(args)
        return raised.exception

    def test_an_engine_failure_names_the_pass_and_quotes_its_start(self):
        def execute(prompt, **kwargs):
            self.assertEqual(kwargs["step"], "literature_notability")
            self.assertEqual(
                kwargs["raw_location"],
                "in artifact review-packets-42 at a1b2c3d4e5f6/raw/literature_notability.txt",
            )
            raise engine.PassFailure(
                "review engine did not return a JSON object",
                step=kwargs["step"],
                engine="codex:gpt-6-sol",
                error_class="engine_refusal",
                exit_status=0,
                output=REFUSAL,
                raw_location=kwargs["raw_location"],
            )

        error = self.run_review(execute, rubric_step={"id": "literature_notability"})
        self.assertIsInstance(error, ReviewPassError)
        self.assertEqual(
            str(error),
            "engine_refusal: the literature_notability pass failed: review engine did not return a "
            f"JSON object (engine codex:gpt-6-sol, exit 0, output {len(REFUSAL)} characters, raw output in "
            "artifact review-packets-42 at a1b2c3d4e5f6/raw/literature_notability.txt); "
            f"output begins: {json.dumps(REFUSAL)}",
        )

    def test_a_coverage_failure_is_a_rejected_result_with_its_names(self):
        answer = {"step": "statement_alignment", "declarations_checked": ["A.one", "Z.extra"]}

        def execute(prompt, **kwargs):
            kwargs["raw_path"].parent.mkdir(parents=True, exist_ok=True)
            kwargs["raw_path"].write_text(json.dumps(answer), encoding="utf-8")
            return answer, {"usage_status": "unavailable", "turns": []}

        error = self.run_review(
            execute,
            rubric_step={"id": "statement_alignment", "requires_declaration_coverage": True},
            mechanical={"status": "pass", "comparator": {"theorem_names": ["A.one", "A.two", "A.three"]}},
        )
        self.assertIsInstance(error, ReviewPassError)
        self.assertEqual(error.error_class, "result_rejected")
        self.assertEqual(
            error.summary,
            "result_rejected: the statement_alignment pass failed: statement_alignment declaration "
            "coverage must exactly match every Comparator-selected theorem and definition, in "
            "configuration order: expected 3 declarations, returned 2; 2 missing, 1 extra (engine "
            f"codex:gpt-6-sol, exit 0, output {len(json.dumps(answer))} characters, raw output in "
            "artifact review-packets-42 at a1b2c3d4e5f6/raw/statement_alignment.txt)",
        )
        self.assertTrue(str(error).endswith("; detail: missing: A.two, A.three; extra: Z.extra"))
        self.assertIn('output begins: "{\\"step\\": \\"statement_alignment\\"', str(error))
        self.assertNotIn("A.two", error.summary)

    def test_a_result_holding_a_credential_is_refused_without_quoting_it(self):
        answer = {"step": "metadata", "summary": "sk-" + "b" * 30}

        def execute(prompt, **kwargs):
            kwargs["raw_path"].parent.mkdir(parents=True, exist_ok=True)
            kwargs["raw_path"].write_text(json.dumps(answer), encoding="utf-8")
            return answer, {"usage_status": "unavailable", "turns": []}

        error = self.run_review(execute, rubric_step={"id": "metadata"})
        self.assertIsInstance(error, ReviewPassError)
        self.assertEqual(error.error_class, "result_rejected")
        self.assertIn("refusing to release the metadata review pass", str(error))
        self.assertNotIn("bbbb", str(error))
        self.assertNotIn("output begins", str(error))


if __name__ == "__main__":
    unittest.main()
