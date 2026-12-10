import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from palomar_reviewer import broker, cli, engine

BROKER_CAPABILITY = "capability-for-one-pass"
BROKER_SUMMARY = {"schema_version": 1, "requests": 2, "refusals": {}}


@contextlib.contextmanager
def pinned_codex():
    """Take the installed-Codex check as given, for tests that are not it."""
    with mock.patch.object(engine, "require_pinned_codex"):
        yield


@contextlib.contextmanager
def fake_broker(summary=None):
    """A started broker without the child process, for the pass around it."""
    handle = SimpleNamespace(
        base_url="http://127.0.0.1:4321/v1",
        capability=BROKER_CAPABILITY,
        summary=BROKER_SUMMARY if summary is None else summary,
        exit_status=0,
    )

    @contextlib.contextmanager
    def started(*, policy, upstream_key):
        handle.policy = policy
        handle.upstream_key = upstream_key
        yield handle

    with pinned_codex(), mock.patch.object(engine.model_broker, "started_broker", started):
        yield handle


class EngineConfigurationTests(unittest.TestCase):
    def test_supported_engines_and_custom_command_requirement_are_one_contract(self):
        engine.validate_config("codex", None)
        engine.validate_config("claude", None)
        engine.validate_config("command", "review --json")
        with self.assertRaisesRegex(engine.EngineError, "--command is required"):
            engine.validate_config("command", None)
        with self.assertRaisesRegex(engine.EngineError, "--command is required"):
            engine.validate_config("command", "  \t")
        with self.assertRaisesRegex(engine.EngineError, "unsupported engine: future"):
            engine.validate_config("future", None)

    def test_codex_arguments_preserve_model_reasoning_and_output_contract(self):
        self.assertEqual(
            engine.codex_arguments(
                schema_name="schema.json",
                output_name="message.txt",
                model="gpt-test",
                reasoning_effort="high",
                broker_base_url="http://127.0.0.1:4321/v1",
            ),
            [
                "codex",
                "exec",
                "--sandbox",
                "read-only",
                "--ephemeral",
                "--ignore-user-config",
                "--json",
                "--output-schema",
                "/output/schema.json",
                "--output-last-message",
                "/output/message.txt",
                "--cd",
                "/workspace",
                "--model",
                "gpt-test",
                "-c",
                'model_provider="palomar_broker"',
                "-c",
                'model_providers.palomar_broker.name="Palomar loopback model broker"',
                "-c",
                'model_providers.palomar_broker.base_url="http://127.0.0.1:4321/v1"',
                "-c",
                'model_providers.palomar_broker.wire_api="responses"',
                "-c",
                'model_providers.palomar_broker.env_key="PALOMAR_MODEL_BROKER_TOKEN"',
                "-c",
                "model_providers.palomar_broker.stream_idle_timeout_ms=660000",
                "-c",
                'web_search="disabled"',
                "-c",
                "agents.enabled=false",
                "-c",
                'model_reasoning_summary="none"',
                "-c",
                'model_verbosity="medium"',
                "-c",
                "model_context_window=272000",
                "-c",
                "model_reasoning_effort=high",
                "-",
            ],
        )

    def test_the_provider_is_not_named_as_one_with_a_second_endpoint(self):
        """Pinned Codex compacts remotely for a provider it takes for OpenAI.

        It decides that from the provider name and the base URL, and it does it
        on `/responses/compact`, which the broker does not serve. Naming the
        provider for what it is keeps a long pass on the one endpoint.
        """
        argv = engine.codex_arguments(
            schema_name="schema.json",
            output_name="message.txt",
            model="gpt-test",
            reasoning_effort=None,
            broker_base_url="http://127.0.0.1:4321/v1",
        )
        configured = " ".join(argv).lower()
        self.assertNotIn('.name="openai"', configured)
        for azure in ("openai.azure.", "cognitiveservices.azure.", "aoai.azure."):
            self.assertNotIn(azure, configured)

    def test_claude_and_custom_arguments_preserve_current_capabilities(self):
        schema = {"type": "object"}
        claude = engine.claude_arguments(
            schema=schema,
            model="claude-test",
            allow_network=True,
        )
        self.assertEqual(claude[claude.index("--permission-mode") + 1], "auto")
        self.assertEqual(claude[claude.index("--tools") + 1], "WebSearch,WebFetch")
        self.assertEqual(claude[claude.index("--json-schema") + 1], '{"type":"object"}')
        self.assertEqual(claude[-2:], ["--model", "claude-test"])
        claude_without_tools = engine.claude_arguments(
            schema=schema,
            model=None,
            allow_network=False,
        )
        self.assertEqual(
            claude_without_tools[claude_without_tools.index("--tools") + 1],
            "",
        )
        self.assertEqual(
            engine.custom_arguments("review --format json 'two words'"),
            ["review", "--format", "json", "two words"],
        )

    def test_model_identity_uses_the_executable_the_engine_will_run(self):
        self.assertEqual(engine.identity("codex", "gpt-test", None), "codex:gpt-test")
        self.assertEqual(engine.identity("claude", None, None), "claude:default")
        self.assertEqual(
            engine.identity(
                "command",
                None,
                "'/opt/Palomar Reviewer/bin/reviewer' --json",
            ),
            "command:/opt/Palomar Reviewer/bin/reviewer",
        )
        with self.assertRaisesRegex(engine.EngineError, "invalid --command"):
            engine.identity("command", None, "'unterminated")

    def test_subprocess_failure_retains_the_cli_diagnostic_shape(self):
        failed = subprocess.CompletedProcess(
            ["engine", "one", "two", "ignored"],
            7,
            "",
            "provider unavailable\n",
        )
        with mock.patch.object(engine.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(
                engine.EngineError,
                r"engine one two failed \(7\): provider unavailable",
            ):
                engine._run(["engine", "one", "two", "ignored"], input_text="prompt")

    def test_timeout_is_an_engine_failure_without_provider_output(self):
        with mock.patch.object(
            engine.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["engine", "one"], 7),
        ):
            with self.assertRaisesRegex(
                engine.EngineError, "engine one timed out after 7 seconds"
            ):
                engine._run(["engine", "one"], timeout=7)

    def test_subprocess_start_and_decode_failures_are_engine_failures(self):
        failures = (
            (OSError("could not start"), "could not start"),
            (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid"), "invalid"),
        )
        for error, message in failures:
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(engine.subprocess, "run", side_effect=error):
                    with self.assertRaisesRegex(engine.EngineError, message):
                        engine._run(["engine"])


class EngineExecutionTests(unittest.TestCase):
    def test_codex_collects_events_usage_and_the_final_message(self):
        turn = {
            "input_tokens": 100,
            "cached_input_tokens": 20,
            "cache_write_input_tokens": 10,
            "output_tokens": 5,
            "reasoning_output_tokens": 2,
        }
        events = json.dumps({"type": "turn.completed", "usage": turn}) + "\n"
        schema = {
            "type": "object",
            "required": ["step"],
            "properties": {"step": {"type": "string"}},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            raw = root / "raw" / "metadata.txt"
            source.mkdir()

            def completed(argv, **kwargs):
                output = raw.parent / ".metadata.txt.engine-output"
                (output / "message.txt").write_text('{"step":"metadata"}', encoding="utf-8")
                return SimpleNamespace(stdout=events)

            with (
                mock.patch.object(
                    engine,
                    "isolated_command",
                    side_effect=lambda _engine, argv, **_kwargs: argv,
                ),
                mock.patch.object(engine, "_run", side_effect=completed) as runner,
                fake_broker() as handle,
            ):
                result, usage = engine.execute(
                    "review this",
                    engine="codex",
                    command=None,
                    model="gpt-test",
                    cwd=source,
                    schema=schema,
                    raw_path=raw,
                    reasoning_effort="medium",
                )

            self.assertEqual(handle.policy.model, "gpt-test")
            self.assertEqual(handle.policy.reasoning_effort, "medium")
            self.assertEqual(usage["broker"], BROKER_SUMMARY)
            argv = runner.call_args.args[0]
            self.assertEqual(argv[:2], ["codex", "exec"])
            self.assertIn("--ignore-user-config", argv)
            self.assertEqual(argv[argv.index("--model") + 1], "gpt-test")
            self.assertIn("model_reasoning_effort=medium", argv)
            self.assertEqual(runner.call_args.kwargs["input_text"], "review this")
            self.assertEqual(runner.call_args.kwargs["timeout"], 7200)
            self.assertEqual(result, {"step": "metadata"})
            self.assertEqual(usage["usage_status"], "recorded")
            self.assertEqual(usage["turns"], [turn])
            self.assertEqual(raw.read_text(encoding="utf-8"), '{"step":"metadata"}')
            self.assertEqual(
                (raw.parent / "metadata.events.jsonl").read_text(encoding="utf-8"),
                events,
            )
            self.assertEqual(
                json.loads(
                    (raw.parent / ".metadata.txt.engine-output" / "schema.json").read_text(
                        encoding="utf-8"
                    )
                ),
                schema,
            )

    def test_codex_namespace_binds_the_exact_native_platform_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = root / "node_modules" / "@openai"
            wrapper = scope / "codex" / "bin" / "codex.js"
            native = scope / "codex-linux-x64"
            binary = root / "node_modules" / ".bin" / "codex"
            wrapper.parent.mkdir(parents=True)
            native.mkdir()
            binary.parent.mkdir(parents=True)
            wrapper.write_text("", encoding="utf-8")
            (native / "package.json").write_text("{}\n", encoding="utf-8")
            binary.symlink_to(Path("../@openai/codex/bin/codex.js"))
            source = root / "source"
            source.mkdir()

            programs = {
                "bwrap": "/usr/bin/bwrap",
                "codex": str(binary),
                "node": str(Path(engine.shutil.which("node") or "").resolve()),
            }
            with (
                mock.patch.object(engine.shutil, "which", side_effect=programs.get),
                mock.patch.object(engine.sys, "platform", "linux"),
                mock.patch.object(engine.platform, "machine", return_value="x86_64"),
            ):
                command = engine.isolated_command(
                    "codex",
                    ["codex", "exec"],
                    cwd=source,
                    output_dir=root / "output",
                    broker_socket_dir=source.parent,
                    relay_dir=source.parent,
                    secret_args_fd=9,
                )

            bind = command.index("/engine/node_modules/@openai/codex-linux-x64")
            self.assertEqual(
                command[bind - 2 : bind + 1],
                ["--ro-bind", str(native), command[bind]],
            )

            (native / "package.json").unlink()
            native.rmdir()
            with (
                mock.patch.object(engine.shutil, "which", side_effect=programs.get),
                mock.patch.object(engine.sys, "platform", "linux"),
                mock.patch.object(engine.platform, "machine", return_value="x86_64"),
                self.assertRaisesRegex(engine.EngineError, "codex-linux-x64"),
            ):
                engine.isolated_command(
                    "codex",
                    ["codex", "exec"],
                    cwd=source,
                    output_dir=root / "other-output",
                    broker_socket_dir=source.parent,
                    relay_dir=source.parent,
                    secret_args_fd=9,
                )
    def test_library_sources_are_bound_read_only_beside_the_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            libraries = root / "libraries"
            source.mkdir()
            libraries.mkdir()
            with mock.patch.object(
                engine.shutil,
                "which",
                side_effect={"bwrap": "/usr/bin/bwrap", "true": shutil.which("true")}.get,
            ):
                bound = engine.isolated_command(
                    "command",
                    ["true"],
                    cwd=source,
                    output_dir=root / "output",
                    libraries=libraries,
                )
                unbound = engine.isolated_command(
                    "command", ["true"], cwd=source, output_dir=root / "other-output"
                )
        mount = bound.index(engine.LIBRARIES_MOUNT)
        self.assertEqual(
            bound[mount - 2 : mount + 1],
            ["--ro-bind", str(libraries.resolve()), engine.LIBRARIES_MOUNT],
        )
        self.assertNotIn(engine.LIBRARIES_MOUNT, unbound)

    def test_codex_requires_a_regular_final_message(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with (
                mock.patch.object(
                    engine,
                    "isolated_command",
                    side_effect=lambda _engine, argv, **_kwargs: argv,
                ),
                mock.patch.object(
                    engine,
                    "_run",
                    return_value=SimpleNamespace(stdout=""),
                ),
                fake_broker(),
            ):
                with self.assertRaisesRegex(
                    engine.EngineError, "regular final-message file"
                ):
                    engine.execute(
                        "prompt",
                        engine="codex",
                        command=None,
                        model="gpt-test",
                        cwd=source,
                        schema={"type": "object"},
                        raw_path=root / "raw" / "result.txt",
                    )

    def test_codex_refuses_to_run_without_a_model_the_broker_can_enforce(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with (
                mock.patch.object(engine, "_run") as runner,
                mock.patch.object(engine.model_broker, "started_broker") as started,
            ):
                with self.assertRaisesRegex(engine.EngineError, "requires --model"):
                    engine.execute(
                        "prompt",
                        engine="codex",
                        command=None,
                        model=None,
                        cwd=source,
                        schema={"type": "object"},
                        raw_path=root / "raw" / "result.txt",
                    )
            started.assert_not_called()
            runner.assert_not_called()

    def test_a_broker_that_cannot_start_fails_the_pass_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with (
                pinned_codex(),
                mock.patch.object(engine, "_run") as runner,
                mock.patch.object(
                    engine.model_broker,
                    "started_broker",
                    side_effect=broker.BrokerError("no upstream credential"),
                ),
            ):
                with self.assertRaisesRegex(
                    engine.EngineError, "loopback model broker failed: no upstream credential"
                ):
                    engine.execute(
                        "prompt",
                        engine="codex",
                        command=None,
                        model="gpt-test",
                        cwd=source,
                        schema={"type": "object"},
                        raw_path=root / "raw" / "result.txt",
                    )
            # Nothing ran: a pass with no boundary in front of it is not a pass
            # that runs with the boundary missing.
            runner.assert_not_called()

    def test_a_codex_that_is_not_the_pinned_one_does_not_run(self):
        """Every header and route assumption was read off one release."""
        with mock.patch.object(engine, "codex_version", return_value="codex-cli 0.173.0"):
            engine.require_pinned_codex()
        for found in ("codex-cli 0.174.0", "codex-cli 0.172.9", "", "codex 0.173.0"):
            with self.subTest(version=found):
                with mock.patch.object(engine, "codex_version", return_value=found):
                    with self.assertRaisesRegex(engine.EngineError, "0.173.0"):
                        engine.require_pinned_codex()

    def test_the_prompt_cache_key_follows_the_shared_prefix_and_nothing_else(self):
        key = engine.prompt_cache_key(policy_commit="2" * 40, model="gpt-6-sol")
        self.assertEqual(key, engine.prompt_cache_key(policy_commit="2" * 40, model="gpt-6-sol"))
        self.assertNotEqual(key, engine.prompt_cache_key(policy_commit="3" * 40, model="gpt-6-sol"))
        self.assertNotEqual(key, engine.prompt_cache_key(policy_commit="2" * 40, model="gpt-6"))
        with mock.patch.object(engine, "PINNED_CODEX_VERSION", "0.0.0"):
            self.assertNotEqual(
                key, engine.prompt_cache_key(policy_commit="2" * 40, model="gpt-6-sol")
            )
        engine.model_broker.BrokerPolicy(model="gpt-6-sol", prompt_cache_key=key)

    def test_the_cache_key_reaches_the_broker_policy(self):
        seen = {}

        @contextlib.contextmanager
        def started(*, policy, upstream_key):
            seen["policy"] = policy
            raise engine.model_broker.BrokerError("stop here")
            yield

        with tempfile.TemporaryDirectory() as directory, pinned_codex():
            root = Path(directory)
            with (
                mock.patch.object(engine.model_broker, "started_broker", started),
                self.assertRaisesRegex(engine.EngineError, "stop here"),
            ):
                engine.execute(
                    "prompt",
                    engine="codex",
                    command=None,
                    model="gpt-6-sol",
                    cwd=root,
                    schema={"type": "object"},
                    raw_path=root / "raw" / "step.txt",
                    prompt_cache_key="palomar-key",
                )
        self.assertEqual(seen["policy"].prompt_cache_key, "palomar-key")

    def test_a_pass_can_carry_its_schema_in_the_prompt_instead(self):
        metadata = {
            "type": "object",
            "additionalProperties": False,
            "required": ["step"],
            "properties": {"step": {"type": "string", "enum": ["metadata"]}},
        }

        def run(message, *, schema_in_prompt=True):
            seen = {}
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                raw = root / "raw" / "step.txt"

                def completed(argv, **kwargs):
                    seen["argv"] = argv
                    seen["prompt"] = kwargs["input_text"]
                    output = raw.parent / ".step.txt.engine-output"
                    (output / "message.txt").write_text(message, encoding="utf-8")
                    return SimpleNamespace(stdout="")

                with (
                    mock.patch.object(
                        engine,
                        "isolated_command",
                        side_effect=lambda _engine, argv, **_kwargs: argv,
                    ),
                    mock.patch.object(engine, "_run", side_effect=completed),
                    fake_broker(),
                ):
                    result, _usage = engine.execute(
                        "review this",
                        engine="codex",
                        command=None,
                        model="gpt-test",
                        cwd=root,
                        schema=metadata,
                        raw_path=raw,
                        schema_in_prompt=schema_in_prompt,
                    )
            return result, seen

        result, seen = run('{"step":"metadata"}')
        self.assertEqual(result, {"step": "metadata"})
        self.assertNotIn("--output-schema", seen["argv"])
        self.assertEqual(seen["prompt"], engine.prompt_with_schema("review this", metadata))
        self.assertTrue(seen["prompt"].startswith("review this\n"))
        self.assertIn(json.dumps(metadata, indent=1), seen["prompt"])
        # One fence around the whole answer is tolerated; prose is not.
        self.assertEqual(run('```json\n{"step":"metadata"}\n```')[0], {"step": "metadata"})
        for message in ('Here it is: {"step":"metadata"}', '{"step":"metadata"} done'):
            with self.subTest(message=message):
                with self.assertRaisesRegex(engine.EngineError, "did not return a JSON object"):
                    run(message)
        # With no structured output to hold it, the pass's schema still decides.
        for message in ('{"step":"synthesis"}', '{"step":"metadata","extra":1}', "{}"):
            with self.subTest(message=message):
                with self.assertRaisesRegex(engine.EngineError, "schema"):
                    run(message)
        _result, seen = run('{"step":"metadata"}', schema_in_prompt=False)
        self.assertIn("--output-schema", seen["argv"])
        self.assertEqual(seen["prompt"], "review this")

    def test_a_pass_with_its_schema_in_the_prompt_may_omit_only_unowned_scores(self):
        step = {
            "id": "proof_account",
            "score_keys": ["proof_alignment"],
        }
        schema = cli.step_schema_for_rubric(step)
        result = {
            "step": "proof_account",
            "outcome": "neutral",
            "summary": "s",
            "findings": [],
            "scores": {key: None for key in cli.STEP_SCORE_KEYS},
            "trust_level": None,
            "sources_checked": ["README.md"],
            "declarations_checked": [],
            "codes_checked": [],
            "internal_notes": [],
        }
        result["scores"]["proof_alignment"] = 4

        def run(answer, *, schema_in_prompt=True):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                raw = root / "raw" / "step.txt"

                def completed(argv, **kwargs):
                    output = raw.parent / ".step.txt.engine-output"
                    (output / "message.txt").write_text(json.dumps(answer), encoding="utf-8")
                    return SimpleNamespace(stdout="")

                with (
                    mock.patch.object(
                        engine,
                        "isolated_command",
                        side_effect=lambda _engine, argv, **_kwargs: argv,
                    ),
                    mock.patch.object(engine, "_run", side_effect=completed),
                    fake_broker(),
                ):
                    return engine.execute(
                        "review this",
                        engine="codex",
                        command=None,
                        model="gpt-test",
                        cwd=root,
                        schema=schema,
                        raw_path=raw,
                        schema_in_prompt=schema_in_prompt,
                    )[0]

        self.assertEqual(run(result), result)
        # The canary's failure: an unowned key left out is filled in as null.
        dropped = {**result, "scores": dict(result["scores"])}
        del dropped["scores"]["notability"]
        self.assertEqual(run(dropped), result)
        # A missing key the pass owns still fails validation.
        unscored = {**result, "scores": dict(result["scores"])}
        del unscored["scores"]["proof_alignment"]
        with self.assertRaisesRegex(engine.EngineError, r"schema \(required\)"):
            run(unscored)
        # An unowned key given a score is still refused, not overwritten.
        overreach = {**result, "scores": {**result["scores"], "notability": 3}}
        with self.assertRaisesRegex(engine.EngineError, "schema"):
            run(overreach)
        # Without the schema in the prompt, structured output holds the model,
        # and nothing is filled in.
        with self.assertRaisesRegex(engine.EngineError, r"schema \(required\)"):
            run(dropped, schema_in_prompt=False)

    def test_a_custom_command_is_not_given_the_schema_in_its_prompt(self):
        schema = {"type": "object", "required": ["step"], "properties": {"step": {}}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                mock.patch.object(
                    engine,
                    "isolated_command",
                    side_effect=lambda _engine, argv, **_kwargs: argv,
                ),
                mock.patch.object(
                    engine, "_run", return_value=SimpleNamespace(stdout='{"step":"x"}')
                ) as runner,
            ):
                result, _usage = engine.execute(
                    "review this",
                    engine="command",
                    command="reviewer",
                    model=None,
                    cwd=root,
                    schema=schema,
                    raw_path=root / "raw" / "step.txt",
                    schema_in_prompt=True,
                )
        self.assertEqual(result, {"step": "x"})
        self.assertEqual(runner.call_args.kwargs["input_text"], "review this")

    def test_a_pass_whose_broker_left_no_account_is_refused(self):
        turn = {
            "input_tokens": 1,
            "cached_input_tokens": 0,
            "cache_write_input_tokens": 0,
            "output_tokens": 1,
            "reasoning_output_tokens": 0,
        }
        events = json.dumps({"type": "turn.completed", "usage": turn}) + "\n"
        for name, broken in (
            ("no summary", {"summary": None, "exit_status": 0}),
            ("an abnormal exit", {"summary": BROKER_SUMMARY, "exit_status": -9}),
        ):
            with self.subTest(broker=name):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    source = root / "source"
                    raw = root / "raw" / "metadata.txt"
                    source.mkdir()

                    def completed(argv, _raw=raw, **kwargs):
                        output = _raw.parent / ".metadata.txt.engine-output"
                        (output / "message.txt").write_text("{}", encoding="utf-8")
                        return SimpleNamespace(stdout=events)

                    with (
                        mock.patch.object(
                            engine,
                            "isolated_command",
                            side_effect=lambda _engine, argv, **_kwargs: argv,
                        ),
                        mock.patch.object(engine, "_run", side_effect=completed),
                        fake_broker() as handle,
                    ):
                        handle.summary = broken["summary"]
                        handle.exit_status = broken["exit_status"]
                        with self.assertRaisesRegex(
                            engine.EngineError, "did not shut down cleanly"
                        ):
                            engine.execute(
                                "prompt",
                                engine="codex",
                                command=None,
                                model="gpt-test",
                                cwd=source,
                                schema={"type": "object"},
                                raw_path=raw,
                            )

    def test_the_capability_reaches_the_namespace_off_the_command_line(self):
        """The one credential in the namespace arrives through a pipe, not argv."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            raw = root / "raw" / "metadata.txt"
            source.mkdir()
            seen: dict[str, object] = {}

            def completed(argv, **kwargs):
                fd = seen["fd"]
                assert isinstance(fd, int)
                seen["args"] = os.read(fd, 4096)
                seen["pass_fds"] = kwargs["pass_fds"]
                output = raw.parent / ".metadata.txt.engine-output"
                (output / "message.txt").write_text("{}", encoding="utf-8")
                return SimpleNamespace(stdout="")

            def isolated(_engine, argv, *, secret_args_fd=None, **_kwargs):
                seen["fd"] = secret_args_fd
                return ["bwrap", "--args", str(secret_args_fd), "--", *argv]

            with (
                mock.patch.object(engine, "isolated_command", side_effect=isolated),
                mock.patch.object(engine, "_run", side_effect=completed) as runner,
                fake_broker(),
            ):
                engine.execute(
                    "prompt",
                    engine="codex",
                    command=None,
                    model="gpt-test",
                    cwd=source,
                    schema={"type": "object"},
                    raw_path=raw,
                )

            self.assertEqual(
                seen["args"],
                b"--setenv\0PALOMAR_MODEL_BROKER_TOKEN\0" + BROKER_CAPABILITY.encode("utf-8"),
            )
            self.assertEqual(seen["pass_fds"], (seen["fd"],))
            self.assertNotIn(BROKER_CAPABILITY, " ".join(runner.call_args.args[0]))
            # And the descriptor is closed again, whatever the pass did.
            with self.assertRaises(OSError):
                os.fstat(seen["fd"])

    def test_custom_command_receives_prompt_and_persists_its_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            raw = root / "raw" / "custom.txt"
            source.mkdir()
            completed = SimpleNamespace(stdout='{"accepted":true}\n')
            with (
                mock.patch.object(
                    engine,
                    "isolated_command",
                    side_effect=lambda _engine, argv, **_kwargs: argv,
                ),
                mock.patch.object(engine, "_run", return_value=completed) as runner,
            ):
                result, usage = engine.execute(
                    "custom prompt",
                    engine="command",
                    command="reviewer --mode 'two words'",
                    model=None,
                    cwd=source,
                    schema={
                        "type": "object",
                        "required": ["accepted"],
                        "properties": {"accepted": {"type": "boolean"}},
                    },
                    raw_path=raw,
                )

            self.assertEqual(runner.call_args.args[0], ["reviewer", "--mode", "two words"])
            self.assertEqual(runner.call_args.kwargs["input_text"], "custom prompt")
            self.assertEqual(result, {"accepted": True})
            self.assertEqual(usage["usage_status"], "unavailable")
            self.assertEqual(raw.read_text(encoding="utf-8"), '{"accepted":true}\n')

    def test_result_must_be_exactly_one_json_object(self):
        self.assertEqual(engine.parse_json('  {"accepted":true}\n'), {"accepted": True})
        for text in (
            "not a result",
            'result\n```json\n{"accepted":true}\n```',
            'result: {"accepted":true}',
            '{"accepted":true}\nfinished',
            '[{"accepted":true}]',
        ):
            with self.subTest(text=text):
                with self.assertRaisesRegex(
                    engine.EngineError, "did not return a JSON object"
                ):
                    engine.parse_json(text)

    def test_a_stray_backslash_in_a_result_string_is_read_as_a_literal_one(self):
        # A canary's literature_notability answer wrote TeX unescaped.
        self.assertEqual(
            engine.parse_json('{"summary": "The bound \\(1 - 3 \\le x\\) holds"}'),
            {"summary": "The bound \\(1 - 3 \\le x\\) holds"},
        )
        # Valid escapes beside a stray one keep their meaning.
        self.assertEqual(
            engine.parse_json('{"a": "line\\none \\"q\\" \\\\( \\u00e9 \\%"}'),
            {"a": 'line\none "q" \\( é \\%'},
        )
        # Valid JSON is never rewritten, and the repair makes nothing else parse.
        self.assertEqual(engine.parse_json('{"a": "\\\\("}'), {"a": "\\("})
        for text in ('{"a": "\\(" finished', 'note \\( {"a": 1}', '{"a": \\x}'):
            with self.subTest(text=text):
                with self.assertRaisesRegex(engine.EngineError, "did not return a JSON object"):
                    engine.parse_json(text)

    def test_result_schema_failure_is_a_concise_engine_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with (
                mock.patch.object(
                    engine,
                    "isolated_command",
                    side_effect=lambda _engine, argv, **_kwargs: argv,
                ),
                mock.patch.object(
                    engine,
                    "_run",
                    return_value=SimpleNamespace(stdout='{"accepted":"secret value"}'),
                ),
            ):
                with self.assertRaisesRegex(
                    engine.EngineError,
                    r"result did not match the required schema \(type\)",
                ) as raised:
                    engine.execute(
                        "prompt",
                        engine="command",
                        command="reviewer",
                        model=None,
                        cwd=source,
                        schema={
                            "type": "object",
                            "properties": {"accepted": {"type": "boolean"}},
                        },
                        raw_path=root / "raw" / "result.txt",
                    )
        self.assertNotIn("secret value", str(raised.exception))

    def test_invalid_result_schema_is_an_engine_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with (
                mock.patch.object(
                    engine,
                    "isolated_command",
                    side_effect=lambda _engine, argv, **_kwargs: argv,
                ),
                mock.patch.object(
                    engine,
                    "_run",
                    return_value=SimpleNamespace(stdout="{}"),
                ),
            ):
                with self.assertRaisesRegex(
                    engine.EngineError, "review result schema is invalid"
                ):
                    engine.execute(
                        "prompt",
                        engine="command",
                        command="reviewer",
                        model=None,
                        cwd=source,
                        schema={"type": 12},
                        raw_path=root / "raw" / "result.txt",
                    )

    def test_invalid_config_touches_no_output_path(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory) / "uncreated" / "result.txt"
            with self.assertRaisesRegex(engine.EngineError, "unsupported engine"):
                engine.execute(
                    "prompt",
                    engine="future",
                    command=None,
                    model=None,
                    cwd=Path(directory),
                    schema={"type": "object"},
                    raw_path=raw,
                )
            self.assertFalse(raw.parent.exists())

    def test_filesystem_failure_is_an_engine_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent_file = root / "not-a-directory"
            parent_file.write_text("occupied", encoding="utf-8")
            with self.assertRaisesRegex(engine.EngineError, "review engine I/O failed"):
                engine.execute(
                    "prompt",
                    engine="command",
                    command="reviewer",
                    model=None,
                    cwd=root,
                    schema={"type": "object"},
                    raw_path=parent_file / "result.txt",
                )

    def test_output_decode_failure_is_an_engine_failure(self):
        error = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid output")
        with (
            mock.patch.object(engine, "_execute", side_effect=error),
            self.assertRaisesRegex(engine.EngineError, "review engine I/O failed"),
        ):
            engine.execute(
                "prompt",
                engine="command",
                command="reviewer",
                model=None,
                cwd=Path("."),
                schema={"type": "object"},
                raw_path=Path("result.txt"),
            )

    def test_an_intake_namespace_grants_only_what_it_was_asked_for(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checkout = root / "checkout"
            output = root / "output"
            checkout.mkdir()
            output.mkdir()
            with mock.patch.object(engine.shutil, "which", return_value="/usr/bin/bwrap"):
                command = engine.isolated_intake_command(
                    ["/usr/bin/python3", "verify.py"],
                    chdir=checkout,
                    read_only=[checkout],
                    writable=[output],
                    environment={"HOME": "/nowhere"},
                    network=False,
                )
            separator = command.index("--")
            namespace, argv = command[: separator], command[separator + 1 :]
            self.assertEqual(argv, ["/usr/bin/python3", "verify.py"])
            for flag in ("--die-with-parent", "--new-session", "--unshare-all", "--clearenv"):
                self.assertIn(flag, namespace)
            # A pass that did not ask for a network does not get one, and gets
            # no resolver configuration to use one with either.
            self.assertNotIn("--share-net", namespace)
            self.assertNotIn("/etc/resolv.conf", namespace)
            binds = [
                (token, namespace[index + 1], namespace[index + 2])
                for index, token in enumerate(namespace)
                if token in ("--ro-bind", "--bind")
            ]
            # Named mounts keep the paths they have on the host, so the
            # absolute paths the caller put in the command still resolve.
            self.assertIn(("--ro-bind", str(checkout), str(checkout)), binds)
            # One writable mount, and it is the one that was asked for.
            self.assertEqual(
                [entry for entry in binds if entry[0] == "--bind"],
                [("--bind", str(output), str(output))],
            )
            self.assertEqual(
                namespace[namespace.index("--setenv") : namespace.index("--setenv") + 3],
                ["--setenv", "HOME", "/nowhere"],
            )
            self.assertEqual(namespace[namespace.index("--chdir") + 1], str(checkout))

            with mock.patch.object(engine.shutil, "which", return_value="/usr/bin/bwrap"):
                # A mount the caller named but the host does not have is a
                # refusal, not a namespace quietly missing part of itself.
                with self.assertRaisesRegex(engine.EngineError, "missing path"):
                    engine.isolated_intake_command(
                        ["/usr/bin/python3"],
                        chdir=checkout,
                        read_only=[root / "absent"],
                        writable=[output],
                        environment={},
                        network=False,
                    )
            with (
                mock.patch.object(engine.shutil, "which", return_value=None),
                self.assertRaisesRegex(engine.EngineError, "bubblewrap is required"),
            ):
                engine.isolated_intake_command(
                    ["/usr/bin/python3"],
                    chdir=checkout,
                    read_only=[checkout],
                    writable=[output],
                    environment={},
                    network=False,
                )

    def test_programmer_and_process_control_exceptions_are_not_hidden(self):
        for error in (TypeError("programmer bug"), KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(error=type(error).__name__):
                with (
                    mock.patch.object(engine, "_execute", side_effect=error),
                    self.assertRaises(type(error)),
                ):
                    engine.execute(
                        "prompt",
                        engine="command",
                        command="reviewer",
                        model=None,
                        cwd=Path("."),
                        schema={"type": "object"},
                        raw_path=Path("result.txt"),
                    )


if __name__ == "__main__":
    unittest.main()


class BrokerRelayTests(unittest.TestCase):
    """The namespace's only exit: half-close, bounds and the wrapper's exit status."""

    def broker(self, reply_bytes):
        import socket as socket_module
        import threading as threading_module

        server = socket_module.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    connection, _ = server.accept()
                except OSError:
                    return
                with connection:
                    received = b""
                    while chunk := connection.recv(65536):
                        received += chunk
                    connection.sendall(b"x" * reply_bytes)

        threading_module.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    def test_a_half_closed_request_still_gets_its_whole_response(self):
        import socket as socket_module

        with engine.UnixSocketRelay(self.broker(300_000)) as relay:
            client = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            client.settimeout(10)
            client.connect(str(relay.socket_dir / engine.BROKER_SOCKET_NAME))
            client.sendall(b"GET / HTTP/1.0\r\n\r\n")
            client.shutdown(socket_module.SHUT_WR)
            received = b""
            while chunk := client.recv(65536):
                received += chunk
            client.close()
        self.assertEqual(len(received), 300_000)

    def test_connections_beyond_the_cap_are_refused_and_teardown_closes_the_rest(self):
        import socket as socket_module

        with mock.patch.object(engine, "RELAY_MAX_CONNECTIONS", 2):
            relay = engine.UnixSocketRelay(self.broker(1))
        with relay:
            path = str(relay.socket_dir / engine.BROKER_SOCKET_NAME)
            held = []
            for _ in range(2):
                stalled = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
                stalled.connect(path)
                held.append(stalled)
            extra = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            extra.settimeout(10)
            extra.connect(path)
            self.assertEqual(extra.recv(1), b"")
        for stalled in held:
            stalled.settimeout(10)
            self.assertEqual(stalled.recv(1), b"")
            stalled.close()
        self.assertFalse(relay.directory.exists())

    def test_a_failed_accept_does_not_stop_the_relay(self):
        import errno
        import socket as socket_module

        class FlakyListener:
            """The real listener, whose first accept fails as if out of descriptors."""

            def __init__(self, real):
                self.real, self.failures = real, 0

            def accept(self):
                if self.failures == 0:
                    self.failures += 1
                    raise OSError(errno.EMFILE, "Too many open files")
                return self.real.accept()

            def __getattr__(self, name):
                return getattr(self.real, name)

        relay = engine.UnixSocketRelay(self.broker(5))
        relay._listener = FlakyListener(relay._listener)
        with relay:
            client = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            client.settimeout(10)
            client.connect(str(relay.socket_dir / engine.BROKER_SOCKET_NAME))
            client.shutdown(socket_module.SHUT_WR)
            received = b""
            while chunk := client.recv(65536):
                received += chunk
            client.close()
        self.assertEqual((relay._listener.failures, received), (1, b"xxxxx"))

    def test_the_namespace_relay_survives_a_failed_accept(self):
        """The in-namespace wrapper: its first TCP accept fails, the request still gets through."""
        import socket as socket_module
        import threading as threading_module

        with tempfile.TemporaryDirectory() as directory:
            upstream_path = str(Path(directory) / "broker.sock")
            upstream = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            upstream.bind(upstream_path)
            upstream.listen(4)
            self.addCleanup(upstream.close)

            def serve():
                while True:
                    try:
                        connection, _ = upstream.accept()
                    except OSError:
                        return
                    with connection:
                        while connection.recv(65536):
                            pass
                        connection.sendall(b"ok")

            threading_module.Thread(target=serve, daemon=True).start()
            with socket_module.create_server(("127.0.0.1", 0)) as probe:
                port = probe.getsockname()[1]
            script = Path(directory) / "relay.py"
            script.write_text(engine.RELAY_SOURCE, encoding="utf-8")
            driver = Path(directory) / "driver.py"
            driver.write_text(
                "import errno, runpy, socket, sys\n"
                "real, failed = socket.socket.accept, []\n"
                "def accept(self):\n"
                "    if self.family == socket.AF_INET and not failed:\n"
                "        failed.append(1)\n"
                "        raise OSError(errno.EMFILE, 'Too many open files')\n"
                "    return real(self)\n"
                "socket.socket.accept = accept\n"
                "sys.argv = sys.argv[1:]\n"
                "runpy.run_path(sys.argv[0], run_name='__main__')\n",
                encoding="utf-8",
            )
            child = (
                "import socket, sys, time\n"
                f"for _ in range(100):\n"
                f"    try:\n"
                f"        c = socket.create_connection(('127.0.0.1', {port}), timeout=10)\n"
                f"        break\n"
                f"    except OSError:\n"
                f"        time.sleep(0.05)\n"
                "c.shutdown(socket.SHUT_WR)\n"
                "data = b''\n"
                "while chunk := c.recv(65536):\n"
                "    data += chunk\n"
                "print(data.decode())\n"
            )
            done = subprocess.run(
                [sys.executable, "-I", "-S", str(driver), str(script), "127.0.0.1", str(port),
                 upstream_path, "--", sys.executable, "-I", "-c", child],
                capture_output=True, text=True, timeout=60,
            )
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "ok"), done.stderr)

    def run_wrapper(self, child, *, input_text=""):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "relay.py"
            script.write_text(engine.RELAY_SOURCE, encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-I", "-S", str(script), "127.0.0.1", "0",
                 str(Path(directory) / "absent.sock"), "--", sys.executable, "-I", "-c", child],
                input=input_text, capture_output=True, text=True, timeout=60,
            )

    def test_the_wrapper_passes_stdin_and_exit_status_through(self):
        done = self.run_wrapper(
            "import sys; print(sys.stdin.read().upper()); sys.exit(3)", input_text="prompt"
        )
        self.assertEqual((done.returncode, done.stdout.strip()), (3, "PROMPT"))

    def test_the_wrapper_dies_of_the_signal_its_child_died_of(self):
        done = self.run_wrapper("import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
        self.assertEqual(done.returncode, -15)
