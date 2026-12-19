"""Isolated review-engine execution, independent of CLI orchestration.

This module owns the executable/config boundary for Codex, Claude, and custom
commands: exact argument construction, the Bubblewrap namespace, subprocess
collection, Codex event evidence, and the final JSON result. It deliberately
does not own prompts, rubric policy, delivery, or the credential-output
backstop.

The production Codex path authenticates through `palomar_reviewer.broker`: a
loopback broker holds the real provider key outside the namespace, and the
namespace receives only a per-pass capability that is worthless once the pass
ends. There is no direct-authentication fallback, because a fallback is what an
attacker would aim for. The Claude and custom-command engines have no such
boundary: a custom command is given no provider credential at all, and Claude
still binds its own login file into the namespace, so it refuses to run unless
an operator says out loud that this run is not production.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema

from . import broker as model_broker
from . import usage as usage_accounting


class EngineError(RuntimeError):
    """An engine configuration, containment, or execution failure."""


class EngineProcessError(EngineError):
    """An engine process that failed, with what it had written by then.

    `exit_status` is the process's status, or None when it never exited on its
    own (a timeout) or never started. The text is the same as before, so the
    provider's own sentence (an out-of-credit refusal, say) is still in it.
    """

    def __init__(
        self,
        summary: str,
        *,
        exit_status: int | None,
        stdout: str | None = None,
        stderr: str | None = None,
        detail: str | None = None,
        timed_out: bool = False,
    ) -> None:
        super().__init__(f"{summary}: {detail}" if detail else summary)
        self.summary = summary
        self.detail = detail
        self.exit_status = exit_status
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out


# What kind of failure a review pass met, as `review_error` records it.
# `engine_fault` is everything the engine or this runner got wrong: a failed or
# timed-out process, a broken boundary, an answer that is not a JSON object or
# does not match its schema. `engine_refusal` is an answer that is still not a
# JSON object after one retry and reads as the model declining the task: no
# retry fixes that, and an operator has to review the submission by hand.
# `result_rejected` is a well-formed answer the reviewer's own checks refused,
# such as a declaration-coverage list that does not match the Comparator's.
ENGINE_FAULT = "engine_fault"
ENGINE_REFUSAL = "engine_refusal"
RESULT_REJECTED = "result_rejected"
FAILURE_CLASSES = (ENGINE_FAULT, ENGINE_REFUSAL, RESULT_REJECTED)
# The most of a failed pass's output an error repeats.
OUTPUT_PREFIX_CHARACTERS = 200


def output_prefix(text: str, limit: int = OUTPUT_PREFIX_CHARACTERS) -> str:
    """The start of `text` as one printable line of at most `limit` characters.

    Every run of control, format or other non-printing characters (newlines,
    tabs, escape sequences, bidirectional overrides) becomes one space, so the
    prefix cannot start a new log line, issue a workflow command, recolour a
    terminal or reorder what an operator reads.
    """
    kept: list[str] = []
    gap = False
    for character in text:
        if unicodedata.category(character).startswith(("C", "Z")) and character != " ":
            gap = True
            continue
        if character == " ":
            gap = True
            continue
        if gap and kept:
            kept.append(" ")
        gap = False
        kept.append(character)
        if len(kept) >= limit:
            break
    return "".join(kept)[:limit]


# A refusal is short, is not the start of a JSON value, and says in the first
# person near its start that the model will not do the task. Prose that
# discusses the task, reports what it could not find, or wraps a JSON object is
# not one. The test is deliberately narrow: a false refusal sends a review to
# an operator as a policy question when it was a formatting slip.
REFUSAL_MAX_CHARACTERS = 1500
REFUSAL_WINDOW_CHARACTERS = 400
REFUSAL_PATTERN = re.compile(
    r"\bI\s*(?:can(?:'t|not)|won't|will not|(?:'m|am)\s+(?:unable|not able)\s+to)\s+"
    r"(?:help|assist|comply|fulfil+|do that|do this|continue with|take part in|engage with)\b"
    r"|\bI\s+(?:must|have to)\s+(?:respectfully\s+)?decline\b",
    re.IGNORECASE,
)


def looks_like_refusal(text: str) -> bool:
    """Whether a non-JSON answer reads as the model declining the task."""
    stripped = text.strip()
    if not stripped or len(stripped) > REFUSAL_MAX_CHARACTERS or stripped[0] in "{[`":
        return False
    window = stripped[:REFUSAL_WINDOW_CHARACTERS].replace("\u2019", "'").replace("\u2018", "'")
    return REFUSAL_PATTERN.search(window) is not None


class NotJsonObjectError(EngineError):
    """An answer that is not one JSON object, after the retry if there was one."""

    def __init__(self, message: str, *, refusal: bool = False) -> None:
        super().__init__(message)
        self.error_class = ENGINE_REFUSAL if refusal else ENGINE_FAULT


@dataclass
class PassEvidence:
    """What one pass left behind, kept so that a failure can say what it was."""

    exit_status: int | None = None
    output: str | None = None
    retried: bool = False


class PassFailure(EngineError):
    """A review pass that failed, said in a form an operator can act on.

    `str()` is the summary and any engine diagnostic: the failure class, the
    pass, the engine, its exit status, how long its output was and where that
    output is kept. The start of the output is in `output_prefix` and is not in
    `str()`, because the output is model text about the submission and only the
    caller knows which of its destinations may hold that.
    """

    def __init__(
        self,
        reason: str,
        *,
        step: str,
        engine: str,
        error_class: str = ENGINE_FAULT,
        exit_status: int | None = None,
        output: str | None = None,
        raw_location: str | None = None,
        detail: str | None = None,
        retried: bool = False,
    ) -> None:
        if error_class not in FAILURE_CLASSES:
            raise ValueError(f"unknown review failure class {error_class!r}")
        self.reason = reason
        self.step = step
        self.engine = engine
        self.error_class = error_class
        self.exit_status = exit_status
        self.output_length = None if output is None else len(output)
        self.output_prefix = None if output is None else output_prefix(output)
        self.raw_location = raw_location
        self.detail = detail
        self.retried = retried
        super().__init__(self.summary() + (f": {detail}" if detail else ""))

    def summary(self) -> str:
        """One line with no model or submission text in it."""
        exit_status = "no exit status" if self.exit_status is None else f"exit {self.exit_status}"
        output = (
            "no output" if self.output_length is None
            else f"output {self.output_length} characters"
        )
        kept = self.raw_location or "not kept"
        retried = ", after one retry asking for only the JSON object" if self.retried else ""
        return (
            f"{self.error_class}: the {self.step} pass failed{retried}: {self.reason} "
            f"(engine {self.engine}, {exit_status}, {output}, raw output {kept})"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "class": self.error_class,
            "step": self.step,
            "engine": self.engine,
            "reason": self.reason,
            "exit_status": self.exit_status,
            "output_length": self.output_length,
            "output_prefix": self.output_prefix,
            "raw_location": self.raw_location,
            "retried": self.retried,
        }


SYSTEM_RESOLUTION_PATHS = (
    Path("/etc/ssl/certs"),
    # NixOS keeps the certificate bundle behind absolute symlinks through
    # /etc/static. Binding /etc/ssl/certs alone leaves those links dangling
    # inside the namespace even though the final Nix store is available.
    Path("/etc/static/ssl/certs"),
    Path("/etc/pki"),
    Path("/etc/resolv.conf"),
    Path("/etc/hosts"),
    Path("/etc/nsswitch.conf"),
    Path("/etc/gai.conf"),
    Path("/etc/host.conf"),
    Path("/etc/ld.so.cache"),
)
# The read-only system tree every namespace this module builds is given: the
# interpreters, shared libraries and command-line tools an isolated pass needs
# in order to start at all. Nothing here is writable and nothing here is
# operator state.
SANDBOX_SYSTEM_ROOTS = (
    Path("/nix/store"),
    Path("/run/current-system/sw"),
    Path("/usr"),
    Path("/bin"),
    Path("/lib"),
    Path("/lib64"),
)
# The Claude engine binds a reusable provider login into the same namespace as
# the attacker-authored workspace, which is exactly what the Codex broker
# exists to stop. It has no broker of its own yet, so it is not a production
# engine, and running it has to be a decision somebody made on purpose.
UNBROKERED_CLAUDE_ENV = "PALOMAR_ALLOW_UNBROKERED_CLAUDE"
# Where Palomar's checkout of the Challenge's pinned library sources appears
# inside the namespace, beside rather than within the submitted `/workspace`.
LIBRARIES_MOUNT = "/libraries"
# The Codex namespace has its own network namespace with nothing but loopback.
# Its only way out is one Unix socket, bound in at BROKER_SOCKET_MOUNT, that a
# host-side relay connects to the loopback model broker. Inside, a small relay
# listens on the namespace's own loopback at this port and forwards to that
# socket, because Codex speaks HTTP to a TCP address. DNS has nothing to ask.
BROKER_SOCKET_MOUNT = "/broker"
BROKER_SOCKET_NAME = "broker.sock"
NAMESPACE_BROKER_PORT = 47100
RELAY_MOUNT = "/relay"
RELAY_SOURCE = """\
import os, signal, socket, subprocess, sys, threading, time

host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
if sys.argv[4] != "--":
    sys.exit("relay: malformed arguments")
slots = threading.BoundedSemaphore(32)
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind((host, port))
listener.listen(32)


def pump(source, sink):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        for end in (source, sink):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def connection(client):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(path)
        for end in (client, upstream):
            end.settimeout(900)
        reverse = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        reverse.start()
        pump(client, upstream)
        reverse.join()
    except OSError:
        pass
    finally:
        client.close()
        upstream.close()
        slots.release()


def serve():
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            # A transient failure such as EMFILE: the listener is still
            # open, so stopping here would stall every later request.
            time.sleep(0.05)
            continue
        if not slots.acquire(blocking=False):
            client.close()
            continue
        try:
            threading.Thread(target=connection, args=(client,), daemon=True).start()
        except RuntimeError:
            client.close()
            slots.release()


threading.Thread(target=serve, daemon=True).start()
status = subprocess.call(sys.argv[5:])
if status < 0:
    signal.signal(-status, signal.SIG_DFL)
    os.kill(os.getpid(), -status)
sys.exit(status)
"""


def validate_config(engine: str, command: str | None) -> None:
    """Reject an unsupported engine or a custom engine with no command."""
    if engine not in {"codex", "claude", "command"}:
        raise EngineError(f"unsupported engine: {engine}")
    if engine == "command" and not (command or "").strip():
        raise EngineError("--command is required with --engine command")


def refuse_web_tools(engine: str, *, confidential: bool) -> None:
    """Refuse any engine that could expose web tools to a confidential submission.

    A web search sends its query, which can quote the submission, to a search
    provider Palomar does not disclose as a processor. Codex is invoked with
    `web_search="disabled"` on every pass; the Claude engine's literature pass
    has WebSearch and WebFetch, and a custom command's tools are unknown.
    """
    if confidential and engine != "codex":
        raise EngineError(
            f"the {engine} engine may expose web tools, which a confidential submission refuses; "
            "use the codex engine"
        )


# A JSON escape, or a backslash that does not begin one.
JSON_ESCAPE_OR_STRAY_BACKSLASH = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')


def with_stray_backslashes_escaped(text: str) -> str:
    """`text` with each backslash that does not begin a JSON escape doubled.

    A model that is not held to a structured-output schema sometimes writes
    TeX such as `\\(` or `\\le` into a string without escaping the backslash,
    which no JSON parser accepts. Doubling only the backslashes that cannot
    begin an escape keeps every valid escape as it was and reads the stray ones
    as the literal backslash the model meant.
    """
    return JSON_ESCAPE_OR_STRAY_BACKSLASH.sub(
        lambda match: match.group(0) if match.group(1) else "\\\\", text
    )


def parse_json(text: str) -> dict[str, Any]:
    """Require the complete stripped engine output to be one JSON object.

    One code fence around the whole of it is allowed, since a model that is not
    held to a structured-output schema sometimes adds one; prose is not. A
    backslash that cannot begin a JSON escape is read as a literal backslash
    (`with_stray_backslashes_escaped`), only when the text does not parse as it
    is.
    """
    text = text.strip()
    fenced = re.fullmatch(r"```(?:json)?[ \t]*\n(.*)\n```", text, re.DOTALL)
    if fenced:
        text = fenced.group(1)
    try:
        result = json.loads(text)
    except json.JSONDecodeError:
        try:
            result = json.loads(with_stray_backslashes_escaped(text))
        except json.JSONDecodeError:
            raise NotJsonObjectError("review engine did not return a JSON object") from None
    if not isinstance(result, dict):
        raise NotJsonObjectError("review engine did not return a JSON object")
    return result


CODEX_PROVIDER_ID = "palomar_broker"
# The Codex release the provider wiring below and the broker's forwarded-header
# allowlist were both derived from, and the one CI installs to run the
# integration test against a fake provider. A different release is not refused
# here, because Codex is installed outside this Python artifact; it is stated so
# that a drifting client shows up as a named difference rather than a surprise.
PINNED_CODEX_VERSION = "0.173.0"
CODEX_VERSION_LINE = f"codex-cli {PINNED_CODEX_VERSION}"
CODEX_STREAM_IDLE_MS = int((model_broker.UPSTREAM_READ_SECONDS + 60) * 1000)


def prompt_cache_key(*, policy_commit: str, model: str | None) -> str:
    """The provider cache key every pass of every review under one policy shares.

    Codex keys each request by its own session, so each pass, and each review,
    started with a cold cache even where the requests began with the same
    instructions, tools and binding policy. The provider routes a request to a
    cache by its key together with the start of its prefix and serves only an
    exact prefix match, so a key shared this widely lets one pass read what an
    earlier one wrote without letting any content cross from one submission
    to another. It changes with the policy, the model and the client, which
    are the things that change that shared prefix.
    """
    material = "\0".join(("palomar-review", policy_commit, model or "", PINNED_CODEX_VERSION))
    return "palomar-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:40]


def codex_platform_package() -> str:
    """The optional native package selected by pinned Codex on this host."""
    systems = {"linux": "linux", "darwin": "darwin", "win32": "win32"}
    machines = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}
    system = systems.get(sys.platform)
    machine = machines.get(platform.machine().casefold())
    if system is None or machine is None:
        raise EngineError("the Codex engine does not support this platform")
    return f"codex-{system}-{machine}"


def codex_version() -> str:
    """What the installed Codex says it is, as one line."""
    codex = shutil.which("codex")
    if not codex:
        raise EngineError("codex is required for the codex review engine")
    try:
        found = subprocess.run(
            [codex, "--version"],
            capture_output=True,
            text=True,
            timeout=60,
            env=sandbox_process_environment(),
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as error:
        raise EngineError(f"could not read the Codex version: {error}") from error
    if found.returncode:
        raise EngineError(f"codex --version failed ({found.returncode})")
    return found.stdout.strip()


def require_pinned_codex() -> None:
    """Refuse a Codex this runner's provider and header contract was not read from.

    The broker forwards the headers pinned Codex sends, serves the one route it
    calls, and enforces the request shape it makes. Those are read off a
    particular release, and the integration test proves them against that
    release. A different client is not necessarily wrong, but nothing here has
    checked it, and quietly running a security boundary against assumptions
    nobody verified is the failure this refuses. Upgrading Codex means
    rederiving the contract and moving the pin.
    """
    found = codex_version()
    if found != CODEX_VERSION_LINE:
        raise EngineError(
            f"this reviewer is written against {CODEX_VERSION_LINE} and found {found!r}; "
            "rederive the broker's request and header contract, then move "
            "PINNED_CODEX_VERSION"
        )


# The context window pinned Codex is told the model has, which is where it
# compacts a pass's conversation: the provider's long-context price threshold.
CODEX_CONTEXT_WINDOW_TOKENS = usage_accounting.GPT_5_6_SOL_LONG_CONTEXT_INPUT_TOKENS


def codex_arguments(
    *,
    schema_name: str | None,
    output_name: str,
    model: str,
    reasoning_effort: str | None,
    broker_base_url: str,
) -> list[str]:
    """The exact Codex invocation for one rubric pass.

    The provider is stated here rather than in a configuration file because
    `--ignore-user-config` means Codex loads no `config.toml` at all, not even
    from the temporary `CODEX_HOME`: the trusted machine-level configuration
    has to arrive as overrides, where the submitted repository cannot reach it
    either. Nothing in this list is a credential. The per-pass capability is
    passed to the namespace out of band, so that it is not in the argv of any
    process on the host.

    The provider name matters, and not for display. Pinned Codex offers remote
    compaction, on a second endpoint `{base_url}/responses/compact`, to a
    provider it believes is OpenAI: one named exactly "OpenAI", or one whose
    base URL looks like Azure OpenAI. Anything else compacts locally through
    the ordinary `/responses` call. So a provider named for what it is keeps
    the whole pass on the one endpoint the broker serves, and a rename to
    "OpenAI" would send a long pass at a route the broker refuses.
    """
    provider = f"model_providers.{CODEX_PROVIDER_ID}"
    argv = [
        "codex",
        "exec",
        "--sandbox",
        "read-only",
        "--ephemeral",
        "--ignore-user-config",
        # Events on stdout, so the available turn aggregate is retained from
        # the engine rather than estimated.
        "--json",
        *(["--output-schema", f"/output/{schema_name}"] if schema_name else []),
        "--output-last-message",
        f"/output/{output_name}",
        "--cd",
        "/workspace",
        "--model",
        model,
        "-c",
        f'model_provider="{CODEX_PROVIDER_ID}"',
        "-c",
        f'{provider}.name="Palomar loopback model broker"',
        "-c",
        f'{provider}.base_url="{broker_base_url}"',
        "-c",
        f'{provider}.wire_api="responses"',
        "-c",
        f'{provider}.env_key="{model_broker.CAPABILITY_ENV}"',
        # Longer than the broker's own upstream read deadline, so a provider
        # that stops sending is refused by the broker rather than abandoned and
        # retried by Codex while the broker still holds the first billable
        # request open. Codex's default for a custom provider is five minutes,
        # which is shorter than the broker waits.
        "-c",
        f"{provider}.stream_idle_timeout_ms={CODEX_STREAM_IDLE_MS}",
        # Pinned Codex's catalog offers web search to `gpt-6-sol` even for a
        # custom provider, and the broker refuses every hosted tool, so the
        # client must not ask for one.
        "-c",
        'web_search="disabled"',
        # The catalog entry also turns on multi-agent v2, which gives the
        # model `spawn_agent` and its siblings: more model sessions behind the
        # same per-pass ceilings, doing work no rubric pass asks for. Only the
        # `agents` table overrides the model's own choice.
        "-c",
        "agents.enabled=false",
        # The catalog default is "none" already; stating it keeps a review
        # from paying for summaries nobody reads if that default moves.
        "-c",
        'model_reasoning_summary="none"',
        # The catalog asks for low verbosity. Reviews were written at the
        # provider's default, medium, before this model had a catalog entry,
        # and the prose fields of a review should not get terser because the
        # client changed.
        "-c",
        'model_verbosity="medium"',
        # A request over 272,000 input tokens is billed at twice the input and
        # cache rates for the whole request. The newer Sol catalog entries let
        # a conversation grow to 500,000 before compacting, so the window is
        # held where `gpt-6-sol`'s own entry puts it, below that price step.
        "-c",
        f"model_context_window={CODEX_CONTEXT_WINDOW_TOKENS}",
    ]
    if reasoning_effort:
        argv.extend(["-c", f"model_reasoning_effort={reasoning_effort}"])
    argv.append("-")
    return argv


def claude_arguments(
    *,
    schema: dict[str, Any],
    model: str | None,
    allow_network: bool,
) -> list[str]:
    """The exact Claude invocation for one rubric pass."""
    argv = [
        "claude",
        "--print",
        "--safe-mode",
        "--no-session-persistence",
        "--permission-mode",
        "auto",
        "--tools",
        "WebSearch,WebFetch" if allow_network else "",
        "--output-format",
        "text",
        "--json-schema",
        json.dumps(schema, separators=(",", ":")),
    ]
    if model:
        argv.extend(["--model", model])
    return argv


def custom_arguments(command: str) -> list[str]:
    """Split a configured custom command exactly as a shell command line."""
    try:
        return shlex.split(command)
    except ValueError as error:
        raise EngineError(f"invalid --command: {error}") from error


def identity(engine: str, model: str | None, command: str | None) -> str:
    """Return the durable identity for the configured review engine."""
    validate_config(engine, command)
    if engine == "command":
        # Preserve the configured executable token, including a quoted path.
        # The namespace builder may resolve that token to a bound absolute path
        # later. Malformed shell syntax fails here rather than being recorded.
        parts = custom_arguments(command or "")
        return f"command:{parts[0]}"
    return f"{engine}:{model or 'default'}"


def sandbox_process_environment() -> dict[str, str]:
    """The environment Bubblewrap itself is started with, holding nothing.

    `--clearenv` answers what the engine process sees, which is not the same
    question. Bubblewrap leaves a reaper at PID 1 inside the namespace and that
    reaper is Bubblewrap, which never execs, so `/proc/1/environ` in there is
    whatever Bubblewrap was started with. A model that thought to read it would
    find every operator credential the reviewer holds: the upstream provider
    key, `GH_TOKEN`, the archive token. `--clearenv` cannot help, because by
    then it has already done its job on a different process.

    So the reviewer hands Bubblewrap an environment with nothing in it worth
    reading. `PATH` is kept because it names directories rather than secrets,
    and dropping it would change how an operator's own tooling resolves.
    """
    return {
        "PATH": os.environ.get("PATH", ""),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _run(
    command: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 3600,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            command,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            pass_fds=pass_fds,
            # Every command this runs is a namespace launch, and the namespace
            # can read the launcher's environment. See above.
            env=sandbox_process_environment(),
        )
    except subprocess.TimeoutExpired as error:
        raise EngineProcessError(
            f"{' '.join(command[:3])} timed out after {timeout} seconds",
            exit_status=None,
            stdout=_partial_text(error.stdout),
            stderr=_partial_text(error.stderr),
            timed_out=True,
        ) from None
    except (OSError, UnicodeError) as error:
        raise EngineError(f"could not run {' '.join(command[:3])}: {error}") from error
    if proc.returncode:
        detail = (proc.stderr or proc.stdout).strip()[-5000:]
        raise EngineProcessError(
            f"{' '.join(command[:3])} failed ({proc.returncode})",
            exit_status=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            detail=detail,
        )
    return proc


def _partial_text(value: str | bytes | None) -> str | None:
    """What a timed-out process had written, which may arrive as bytes."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _bind_if_present(command: list[str], source: Path, destination: str) -> None:
    if source.exists():
        command.extend(["--ro-bind", str(source), destination])


def sandbox_environment_args(values: dict[str, str]) -> bytes:
    """Bubblewrap `--setenv` arguments for values that must not appear in argv.

    Bubblewrap reads NUL-separated arguments from a file descriptor with
    `--args`, which is how the per-pass capability reaches the namespace
    environment without also reaching the process table, where every account on
    the host could read it.
    """
    parts: list[str] = []
    for name, value in values.items():
        if "\0" in name or "\0" in value:
            raise EngineError("a sandbox environment value contains a NUL byte")
        parts.extend(("--setenv", name, value))
    return b"\0".join(part.encode("utf-8") for part in parts)


def isolated_command(
    engine: str,
    argv: list[str],
    *,
    cwd: Path,
    output_dir: Path,
    secret_args_fd: int | None = None,
    libraries: Path | None = None,
    broker_socket_dir: Path | None = None,
    relay_dir: Path | None = None,
) -> list[str]:
    """Build a fail-closed Linux namespace with no ambient operator home.

    The Codex namespace does not share the runner's network: it has only its
    own loopback, and `broker_socket_dir` (holding the host relay's Unix
    socket) and `relay_dir` (holding the in-namespace relay) are required for
    it. The other engines are not production engines and still share it.

    `libraries`, when given, is Palomar's own read-only checkout of the pinned
    library sources the Challenge imports. It is bound beside the submitted
    repository rather than inside it, so nothing the submitter commits can
    occupy or shadow that path.
    """
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise EngineError("bubblewrap is required to isolate untrusted editorial evidence")
    cwd = cwd.resolve(strict=True)
    if libraries is not None:
        libraries = libraries.resolve(strict=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_dir = output_dir.resolve(strict=True)
    host_home = Path.home().resolve()
    command = [
        bwrap,
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        # Codex reaches its model only through the brokered Unix socket, so its
        # network namespace stays private. The Claude and custom engines'
        # transports need the runner's network; neither is a production engine.
        *([] if engine == "codex" else ["--share-net"]),
        "--clearenv",
        "--tmpfs",
        "/home",
        "--dir",
        "/home/reviewer",
        "--dir",
        "/home/reviewer/.codex",
        "--dir",
        "/home/reviewer/.claude",
        "--dir",
        "/engine",
        "--tmpfs",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--ro-bind",
        str(cwd),
        "/workspace",
        "--bind",
        str(output_dir),
        "/output",
        *(["--ro-bind", str(libraries), LIBRARIES_MOUNT] if libraries is not None else []),
        "--setenv",
        "HOME",
        "/home/reviewer",
        "--setenv",
        "PATH",
        "/run/current-system/sw/bin:/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "LC_ALL",
        "C.UTF-8",
        "--chdir",
        "/workspace",
    ]
    for path in SANDBOX_SYSTEM_ROOTS:
        _bind_if_present(command, path, str(path))
    if engine != "codex":
        for path in SYSTEM_RESOLUTION_PATHS:
            _bind_if_present(command, path, str(path))

    if engine == "codex":
        codex = shutil.which("codex")
        node = shutil.which("node")
        if not codex or not node:
            raise EngineError("codex and node are required for the codex review engine")
        codex_entry = Path(codex).resolve(strict=True)
        try:
            codex_scope = next(parent for parent in codex_entry.parents if parent.name == "@openai")
        except StopIteration as error:
            raise EngineError("could not locate the installed Codex package") from error
        codex_root = codex_scope / "codex"
        platform_name = codex_platform_package()
        platform_root = codex_scope / platform_name
        if not platform_root.is_dir() or platform_root.is_symlink():
            raise EngineError(f"could not locate the installed Codex package {platform_name}")
        _bind_if_present(command, codex_root, "/engine/codex")
        _bind_if_present(
            command,
            platform_root,
            f"/engine/node_modules/@openai/{platform_name}",
        )
        # No credential is bound in, and no Codex login file is reachable. The
        # only authentication in this namespace is the per-pass broker
        # capability, which arrives through `secret_args_fd`. Without that
        # channel there is nothing to authenticate with, and rather than
        # falling back to a reusable key the pass refuses to start.
        if secret_args_fd is None:
            raise EngineError(
                "the Codex engine runs only through the loopback model broker, and no "
                "per-pass capability channel was supplied"
            )
        # CODEX_HOME is an empty tmpfs directory. `--ephemeral` keeps sessions
        # out of it, and `--ignore-user-config` means no config.toml is read
        # from it, so nothing an earlier run or the host left behind applies.
        command.extend(["--setenv", "CODEX_HOME", "/home/reviewer/.codex"])
        if broker_socket_dir is None or relay_dir is None:
            raise EngineError(
                "the Codex engine runs only in a private network namespace, and no broker "
                "socket was supplied"
            )
        interpreter = Path(sys.executable).resolve(strict=True)
        base = Path(sys.base_prefix).resolve(strict=True)
        if not any(base.is_relative_to(root) for root in SANDBOX_SYSTEM_ROOTS):
            _bind_if_present(command, base, str(base))
        command.extend([
            "--ro-bind", str(broker_socket_dir.resolve(strict=True)), BROKER_SOCKET_MOUNT,
            "--ro-bind", str(relay_dir.resolve(strict=True)), RELAY_MOUNT,
        ])
        argv = [
            str(interpreter), "-I", "-S", f"{RELAY_MOUNT}/relay.py",
            "127.0.0.1", str(NAMESPACE_BROKER_PORT), f"{BROKER_SOCKET_MOUNT}/{BROKER_SOCKET_NAME}", "--",
            str(Path(node).resolve(strict=True)), "/engine/codex/bin/codex.js", *argv[1:],
        ]
    elif engine == "claude":
        if os.environ.get(UNBROKERED_CLAUDE_ENV, "").strip() != "1":
            raise EngineError(
                "the Claude engine binds a reusable provider login into the model "
                "namespace and has no broker, so it is not a production engine; set "
                f"{UNBROKERED_CLAUDE_ENV}=1 to run it anyway"
            )
        claude = shutil.which("claude")
        if not claude:
            raise EngineError("claude is required for the Claude review engine")
        _bind_if_present(command, Path(claude).resolve(strict=True), "/engine/claude")
        credentials = host_home / ".claude" / ".credentials.json"
        if not credentials.is_file() or credentials.is_symlink():
            raise EngineError("Claude authentication file is missing or symbolic")
        _bind_if_present(
            command,
            credentials,
            "/home/reviewer/.claude/.credentials.json",
        )
        current_account = host_home / ".claude" / ".current-account"
        if current_account.is_file() and not current_account.is_symlink():
            _bind_if_present(
                command,
                current_account,
                "/home/reviewer/.claude/.current-account",
            )
        argv = ["/engine/claude", *argv[1:]]
    elif engine == "command":
        executable = shutil.which(argv[0])
        if not executable:
            raise EngineError(f"custom review command is unavailable: {argv[0]}")
        resolved = Path(executable).resolve(strict=True)
        if str(resolved).startswith(("/nix/store/", "/run/current-system/sw/", "/usr/", "/bin/")):
            argv[0] = str(resolved)
        else:
            root = resolved.parent.parent if resolved.parent.name == "bin" else resolved.parent
            _bind_if_present(command, root, "/engine/custom-root")
            library_dir = root / "lib"
            if library_dir.is_dir():
                command.extend(["--setenv", "LD_LIBRARY_PATH", "/engine/custom-root/lib"])
            argv[0] = f"/engine/custom-root/{resolved.relative_to(root)}"
    else:
        raise EngineError(f"unsupported isolated review engine: {engine}")
    if secret_args_fd is not None:
        # Last, so that the `--clearenv` above has already run when Bubblewrap
        # reads these and sets them.
        command.extend(["--args", str(secret_args_fd)])
    return [*command, "--", *argv]


def isolated_intake_command(
    argv: list[str],
    *,
    chdir: Path,
    read_only: Sequence[Path],
    writable: Sequence[Path],
    environment: Mapping[str, str],
    network: bool,
) -> list[str]:
    """Build the same fail-closed namespace for a pass that runs no model.

    A review pass is not the only thing the reviewer points at content an
    unrelated account wrote. Intake parsing does it too, over a repository that
    was chosen by whoever submitted it, and a parser that can be made to
    execute is worth as much to an attacker as a model that can be talked into
    it. So the containment is the same containment: no operator home, no
    ambient environment, no filesystem beyond what is named here, and no run at
    all where Bubblewrap is missing.

    Mounts are made at the paths they already have on the host, because the
    caller hands the isolated command absolute paths -- an interpreter, a
    checkout, a Gemfile -- and a namespace that renamed them would only mean
    the caller had to rewrite every one of them.

    `environment` becomes the whole environment inside, and the caller is
    expected to start Bubblewrap itself with no more than the same values:
    `--clearenv` answers for the isolated process, and `/proc/1/environ`
    answers for the launcher. `network` is a decision, not a default: a pass
    that only reads bytes already on disk should say no.
    """
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise EngineError("bubblewrap is required to isolate untrusted editorial evidence")
    command = [
        bwrap,
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--clearenv",
        "--tmpfs",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    if network:
        command.append("--share-net")
    for path in SANDBOX_SYSTEM_ROOTS:
        _bind_if_present(command, path, str(path))
    if network:
        for path in SYSTEM_RESOLUTION_PATHS:
            _bind_if_present(command, path, str(path))
    for option, paths in (("--ro-bind", read_only), ("--bind", writable)):
        for path in paths:
            try:
                source = path.resolve(strict=True)
            except OSError as error:
                raise EngineError(f"cannot isolate a pass over a missing path: {error}") from error
            command.extend([option, str(source), os.path.abspath(path)])
    for name, value in environment.items():
        if "\0" in name or "\0" in value:
            raise EngineError("a sandbox environment value contains a NUL byte")
        command.extend(["--setenv", name, value])
    try:
        chdir.resolve(strict=True)
    except OSError as error:
        raise EngineError(f"cannot isolate a pass with no working directory: {error}") from error
    # The bind destinations above are host paths, so this is one of them.
    command.extend(["--chdir", os.path.abspath(chdir)])
    return [*command, "--", *argv]


RELAY_MAX_CONNECTIONS = 32
RELAY_IDLE_SECONDS = 900
RELAY_ACCEPT_RETRY_SECONDS = 0.05


class UnixSocketRelay:
    """Host side of the namespace's only exit: a Unix socket to the loopback broker.

    The socket lives in a fresh 0700 directory. Every connection is forwarded
    to the broker's TCP port and nowhere else, so the namespace can reach the
    broker and nothing on the runner's network. At most as many connections
    as the broker admits are relayed at once, a stalled one is dropped after
    an idle timeout, and every relayed connection is closed when the pass ends.
    """

    def __init__(self, broker_port: int):
        self.broker_port = broker_port
        self._directory = tempfile.TemporaryDirectory(prefix="palomar-broker-")
        self.directory = Path(self._directory.name)
        os.chmod(self.directory, 0o700)
        self.relay_dir = self.directory / "relay"
        self.relay_dir.mkdir()
        (self.relay_dir / "relay.py").write_text(RELAY_SOURCE, encoding="utf-8")
        self.socket_dir = self.directory / "socket"
        self.socket_dir.mkdir(mode=0o700)
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(self.socket_dir / BROKER_SOCKET_NAME))
        self._listener.listen(RELAY_MAX_CONNECTIONS)
        self._closed = threading.Event()
        self._slots = threading.BoundedSemaphore(RELAY_MAX_CONNECTIONS)
        self._lock = threading.Lock()
        self._open: set[socket.socket] = set()
        self._workers: set[threading.Thread] = set()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> UnixSocketRelay:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._closed.set()
        for end in [self._listener, *self._snapshot()]:
            _shutdown(end)
        self._listener.close()
        self._thread.join(timeout=5)
        for worker in list(self._workers):
            worker.join(timeout=5)
        self._directory.cleanup()

    def _snapshot(self) -> list[socket.socket]:
        with self._lock:
            return list(self._open)

    def _serve(self) -> None:
        while not self._closed.is_set():
            try:
                client, _ = self._listener.accept()
            except OSError:
                if self._closed.is_set():
                    return
                # A transient failure such as EMFILE leaves the listener open;
                # stopping here would stall every later pass's connection.
                time.sleep(RELAY_ACCEPT_RETRY_SECONDS)
                continue
            if not self._slots.acquire(blocking=False):
                client.close()
                continue
            worker = threading.Thread(target=self._connection, args=(client,), daemon=True)
            self._workers.add(worker)
            try:
                worker.start()
            except RuntimeError:
                self._workers.discard(worker)
                client.close()
                self._slots.release()

    def _connection(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            upstream = socket.create_connection(("127.0.0.1", self.broker_port), timeout=30)
            ends = (client, upstream)
            with self._lock:
                # Under the same lock as teardown's snapshot: either teardown
                # sees these ends, or this sees that teardown has begun.
                self._open.update(ends)
                if self._closed.is_set():
                    return
            for end in ends:
                end.settimeout(RELAY_IDLE_SECONDS)
            reverse = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
            reverse.start()
            _pump(client, upstream)
            reverse.join()
        except (OSError, RuntimeError):
            pass
        finally:
            with self._lock:
                self._open.discard(client)
                if upstream is not None:
                    self._open.discard(upstream)
            client.close()
            if upstream is not None:
                upstream.close()
            self._slots.release()
            self._workers.discard(threading.current_thread())


def _shutdown(end: socket.socket) -> None:
    try:
        end.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _pump(source: socket.socket, sink: socket.socket) -> None:
    """Copy one direction; a clean end of stream half-closes, anything else closes both."""
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        _shutdown(source)
        _shutdown(sink)


def namespace_broker_url(broker_base_url: str) -> str:
    """The broker as Codex sees it: the namespace's own loopback, same path."""
    path = urllib.parse.urlsplit(broker_base_url).path
    return f"http://127.0.0.1:{NAMESPACE_BROKER_PORT}{path}"


def _run_brokered_codex(
    prompt: str,
    *,
    model: str | None,
    reasoning_effort: str | None,
    cwd: Path,
    engine_output: Path,
    schema_name: str | None,
    output_name: str,
    libraries: Path | None = None,
    prompt_cache_key: str | None = None,
    cache_breakpoints: Sequence[int] = (),
    events_path: Path | None = None,
    evidence: PassEvidence | None = None,
) -> tuple[str, dict[str, Any]]:
    """One Codex pass, authenticated only by a broker that outlives nothing.

    The broker starts before Codex and is shut down in a `finally`, so a
    timeout, a cancellation, a schema failure, or an exception all invalidate
    the capability on the way out. Anything that stops the broker from starting
    stops the pass: there is no unbrokered path to fall back to.
    """
    if not (model or "").strip():
        raise EngineError(
            "the Codex engine requires --model, because the broker enforces the model "
            "it was configured for"
        )
    require_pinned_codex()
    upstream_key = os.environ.get(model_broker.UPSTREAM_KEY_ENV, "").strip()
    upstream_account_id: str | None = None
    upstream = "api"
    try:
        # Operator-only and refused in CI: see `broker.CHATGPT_AUTH_FILE_ENV`.
        # Either way the credential is read here, by trusted code, and goes to
        # the broker child on its control pipe; the namespace never holds it.
        chatgpt = model_broker.local_chatgpt_credential()
    except model_broker.BrokerError as error:
        raise EngineError(f"the loopback model broker failed: {error}") from error
    if chatgpt is not None:
        if upstream_key:
            raise EngineError(
                f"set {model_broker.UPSTREAM_KEY_ENV} or {model_broker.CHATGPT_AUTH_FILE_ENV}, "
                "not both"
            )
        upstream = "chatgpt"
        upstream_key = chatgpt.access_token
        upstream_account_id = chatgpt.account_id
    try:
        policy = model_broker.BrokerPolicy(
            model=model or "",
            reasoning_effort=reasoning_effort,
            upstream=upstream,
            upstream_origin=model_broker.configured_upstream_origin(upstream=upstream),
            prompt_cache_key=prompt_cache_key,
            cache_breakpoints=tuple(
                (offset, model_broker.text_prefix_digest(prompt[:offset]))
                for offset in cache_breakpoints
                if 0 < offset < len(prompt)
            ) if prompt_cache_key is not None else (),
        )
    except model_broker.BrokerError as error:
        raise EngineError(f"the loopback model broker failed: {error}") from error
    try:
        with model_broker.started_broker(
            policy=policy,
            upstream_key=upstream_key,
            # Only the operator-only ChatGPT route names an account.
            **({"upstream_account_id": upstream_account_id} if upstream_account_id else {}),
        ) as broker, UnixSocketRelay(urllib.parse.urlsplit(broker.base_url).port or 0) as relay:
            argv = codex_arguments(
                schema_name=schema_name,
                output_name=output_name,
                model=model or "",
                reasoning_effort=reasoning_effort,
                broker_base_url=namespace_broker_url(broker.base_url),
            )
            payload = sandbox_environment_args({model_broker.CAPABILITY_ENV: broker.capability})
            read_fd, write_fd = os.pipe()
            try:
                os.write(write_fd, payload)
                os.close(write_fd)
                write_fd = -1
                try:
                    events = _run(
                        isolated_command(
                            "codex",
                            argv,
                            cwd=cwd,
                            output_dir=engine_output,
                            secret_args_fd=read_fd,
                            libraries=libraries,
                            broker_socket_dir=relay.socket_dir,
                            relay_dir=relay.relay_dir,
                        ),
                        input_text=prompt,
                        timeout=7200,
                        pass_fds=(read_fd,),
                    ).stdout
                except EngineProcessError as error:
                    if events_path is not None and error.stdout:
                        events_path.write_text(error.stdout, encoding="utf-8")
                    raise
                if events_path is not None:
                    # Now, before the broker's own checks below can refuse
                    # the pass and leave no record of what Codex did.
                    events_path.write_text(events, encoding="utf-8")
                if evidence is not None:
                    evidence.exit_status = 0
            finally:
                if write_fd != -1:
                    os.close(write_fd)
                os.close(read_fd)
    except model_broker.BrokerError as error:
        raise EngineError(f"the loopback model broker failed: {error}") from error
    # A pass that produced output but lost its boundary partway is not a pass
    # that succeeded. The summary is the broker saying it served every request
    # this review made and stopped cleanly; without it there is no account of
    # what the ceilings saw, and the result is refused rather than delivered.
    if broker.summary is None or broker.exit_status != 0:
        raise EngineError(
            "the loopback model broker did not shut down cleanly, so this pass has no "
            "account of what it served"
        )
    return events, broker.summary


def prompt_with_schema(prompt: str, schema: Mapping[str, Any]) -> str:
    """A pass's prompt with its result schema stated at the end.

    The provider's prompt cache keys on the request's structured-output schema
    as well as the prompt, and reads it ahead of the prompt, so a schema that
    differs from pass to pass leaves each pass a cold start however much of the
    prompt it shares. Sending one schema for all passes would mean a union the
    model chooses a member of, and it can choose another pass's. So a pass that
    is to share its prefix sends no structured-output schema at all: its own
    schema is written here, at the end, which is the pass's own part of the
    prompt anyway, and the result is validated against it afterwards.
    """
    return (
        f"{prompt}\n# Required result\n\n"
        "Return one bare JSON object, without a code fence or surrounding prose, "
        "that validates against this JSON Schema. Every property it lists is "
        "required and no other property is allowed.\n\n"
        f"{json.dumps(schema, indent=1)}\n"
    )


def with_unowned_scores(result: Any, schema: Mapping[str, Any]) -> Any:
    """`result` with each score key its pass does not own filled in as null.

    A pass that carries its schema in the prompt has no structured output to
    hold the model to it, and the model can leave out a score key it was told
    to set to null (a production canary's proof_account result omitted
    `notability`). A key the schema requires and allows only as null carries no
    judgment, so it is filled in here. A missing key the pass owns, and
    anything else the schema requires, is left missing, so validation still
    refuses it.
    """
    scores_schema = schema.get("properties", {}).get("scores")
    if not (
        isinstance(result, dict)
        and isinstance(result.get("scores"), dict)
        and isinstance(scores_schema, Mapping)
    ):
        return result
    properties = scores_schema.get("properties", {})
    unowned = [
        key
        for key in scores_schema.get("required", ())
        if properties.get(key) == {"type": "null"} and key not in result["scores"]
    ]
    if not unowned:
        return result
    return {**result, "scores": {**result["scores"], **dict.fromkeys(unowned)}}


def retry_prompt(request: str, previous: str) -> str:
    """`request` again, followed by a short request for only the JSON object.

    The original request comes first, unchanged, so the retry shares its
    cached prefix. The earlier answer is quoted so that a model that wrapped
    its object in prose, or fenced it twice, can return the object without
    doing the pass again.
    """
    quoted = previous.strip()
    if len(quoted) > RETRY_QUOTE_CHARACTERS:
        quoted = quoted[:RETRY_QUOTE_CHARACTERS] + "\n[the rest of the earlier answer is omitted]"
    return (
        f"{request}\n# Follow-up\n\n"
        "An earlier answer to this request was not one JSON object. It is quoted "
        "between the lines below.\n\n"
        f"-----\n{quoted}\n-----\n\n"
        "Return only the JSON object the required result above asks for, in that "
        "schema: no prose, no code fence, and nothing before or after the object.\n"
    )


# The most of a rejected answer a retry quotes back.
RETRY_QUOTE_CHARACTERS = 20_000


def _attempt(
    request: str,
    *,
    engine: str,
    command: str | None,
    model: str | None,
    cwd: Path,
    schema: dict[str, Any],
    raw_path: Path,
    in_prompt: bool,
    reasoning_effort: str | None,
    allow_network: bool,
    libraries: Path | None,
    prompt_cache_key: str | None,
    cache_breakpoints: Sequence[int],
    evidence: PassEvidence,
) -> tuple[str, dict[str, Any]]:
    """Run the engine once on `request` and return its answer and usage.

    The attempt's engine-output directory, event log and any stderr are kept
    beside `raw_path` (`attempt_files`).
    """
    engine_output, events_path, stderr_path = attempt_files(raw_path)
    if engine_output.is_symlink() or (engine_output.exists() and not engine_output.is_dir()):
        raise EngineError("review engine-output path is not a real directory")
    if engine_output.is_dir():
        shutil.rmtree(engine_output)
    engine_output.mkdir()
    evidence.exit_status = None
    evidence.output = None
    try:
        if engine == "codex":
            schema_path = engine_output / "schema.json"
            output_path = engine_output / "message.txt"
            _write_json(schema_path, schema)
            try:
                events, broker_summary = _run_brokered_codex(
                    request,
                    model=model,
                    reasoning_effort=reasoning_effort,
                    cwd=cwd,
                    engine_output=engine_output,
                    schema_name=None if in_prompt else schema_path.name,
                    output_name=output_path.name,
                    libraries=libraries,
                    prompt_cache_key=prompt_cache_key,
                    cache_breakpoints=cache_breakpoints,
                    events_path=events_path,
                    evidence=evidence,
                )
            finally:
                # Whatever Codex managed to write before it stopped is the
                # pass's output, failed or not.
                if output_path.is_file() and not output_path.is_symlink():
                    evidence.output = output_path.read_text(encoding="utf-8", errors="replace")
            evidence.exit_status = 0
            events_path.write_text(events, encoding="utf-8")
            usage = usage_accounting.codex_usage(events)
            # Alongside the engine's own turn aggregate, never instead of it: the
            # durable spend evidence stays what Codex reported, and this records
            # what the boundary in front of it saw, including anything it refused.
            usage["broker"] = broker_summary
            if output_path.is_symlink() or not output_path.is_file():
                raise EngineError("Codex did not create a regular final-message file")
            text = output_path.read_text(encoding="utf-8")
        elif engine == "claude":
            argv = claude_arguments(schema=schema, model=model, allow_network=allow_network)
            text = _run(
                isolated_command(
                    "claude", argv, cwd=cwd, output_dir=engine_output, libraries=libraries
                ),
                input_text=request,
                timeout=7200,
            ).stdout
            usage = usage_accounting.unavailable_usage(engine)
        elif engine == "command":
            text = _run(
                isolated_command(
                    "command",
                    custom_arguments(command or ""),
                    cwd=cwd,
                    output_dir=engine_output,
                    libraries=libraries,
                ),
                input_text=request,
                timeout=7200,
            ).stdout
            usage = usage_accounting.unavailable_usage(engine)
        else:
            # Keep this defensive branch aligned with validate_config if another
            # engine is ever admitted there without an implementation here.
            raise EngineError(f"unsupported engine: {engine}")
    except EngineProcessError as error:
        evidence.exit_status = error.exit_status
        if engine != "codex":
            # The Claude and custom engines answer on stdout.
            evidence.output = error.stdout
        if error.stderr:
            stderr_path.write_text(error.stderr, encoding="utf-8")
        raise
    evidence.exit_status = 0
    evidence.output = text
    return text, usage


def attempt_files(raw_path: Path, label: str = "") -> tuple[Path, Path, Path]:
    """The engine-output directory, event log and stderr file of one attempt."""
    stem = f"{raw_path.stem}.{label}" if label else raw_path.stem
    name = f"{stem}{raw_path.suffix}"
    return (
        raw_path.parent / f".{name}.engine-output",
        raw_path.parent / f"{stem}.events.jsonl",
        raw_path.parent / f"{stem}.stderr.txt",
    )


def _set_aside_rejected_attempt(raw_path: Path, text: str) -> None:
    """Keep the first attempt's files under `.rejected` names before the retry.

    `raw_path` itself is removed, so that it only ever holds the answer of the
    attempt a failure describes.
    """
    _save_raw(raw_path.with_name(f"{raw_path.stem}.rejected{raw_path.suffix}"), text)
    raw_path.unlink(missing_ok=True)
    for current, rejected in zip(attempt_files(raw_path), attempt_files(raw_path, "rejected"), strict=True):
        if rejected.is_symlink() or rejected.is_file():
            rejected.unlink()
        elif rejected.is_dir():
            shutil.rmtree(rejected)
        if current.exists() and not current.is_symlink():
            current.rename(rejected)


def _save_raw(path: Path, text: str) -> None:
    if path.is_symlink():
        raise EngineError("review raw-output path became symbolic")
    path.write_text(text, encoding="utf-8")


def _execute(
    prompt: str,
    *,
    engine: str,
    command: str | None,
    model: str | None,
    cwd: Path,
    schema: dict[str, Any],
    raw_path: Path,
    evidence: PassEvidence,
    reasoning_effort: str | None = None,
    allow_network: bool = False,
    libraries: Path | None = None,
    prompt_cache_key: str | None = None,
    schema_in_prompt: bool = False,
    cache_breakpoints: Sequence[int] = (),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Implement one engine pass behind the public operational-error boundary.

    With `schema_in_prompt`, the Codex engine is given `schema` at the end of
    the prompt (`prompt_with_schema`) instead of as its structured-output
    schema, so that passes with different schemas send one request prefix.
    The result is validated against `schema` either way. Other engines are
    given `schema` as before.

    `cache_breakpoints` are character offsets into `prompt` where the part it
    shares with other passes ends. With a cache key, the broker marks each as
    an explicit provider cache breakpoint (`broker.with_cache_breakpoints`);
    other engines ignore them.

    An answer that is not one JSON object is asked for once more
    (`retry_prompt`). The first attempt's answer, event log and engine output
    are kept under `<step>.rejected` names beside `raw_path`, and `raw_path`
    holds the retry's answer. The retry's usage is the
    pass's usage, and the first attempt's is listed under `rejected_attempts`,
    because both were billed.
    """
    validate_config(engine, command)
    in_prompt = engine == "codex" and schema_in_prompt
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    if raw_path.is_symlink() or (raw_path.exists() and not raw_path.is_file()):
        raise EngineError("review raw-output path is not a regular file")
    request = prompt_with_schema(prompt, schema) if in_prompt else prompt
    attempt = {
        "engine": engine,
        "command": command,
        "model": model,
        "cwd": cwd,
        "schema": schema,
        "raw_path": raw_path,
        "in_prompt": in_prompt,
        "reasoning_effort": reasoning_effort,
        "allow_network": allow_network,
        "libraries": libraries,
        "prompt_cache_key": prompt_cache_key,
        "cache_breakpoints": cache_breakpoints,
        "evidence": evidence,
    }
    text, usage = _attempt(request, **attempt)
    _save_raw(raw_path, text)
    try:
        result = parse_json(text)
    except NotJsonObjectError:
        _set_aside_rejected_attempt(raw_path, text)
        first_usage = usage
        evidence.retried = True
        retry_text, usage = _attempt(retry_prompt(request, text), **attempt)
        _save_raw(raw_path, retry_text)
        try:
            result = parse_json(retry_text)
        except NotJsonObjectError:
            refusal = looks_like_refusal(retry_text) or looks_like_refusal(text)
            raise NotJsonObjectError(
                "review engine did not return a JSON object"
                + (", and its answer reads as a refusal" if refusal else ""),
                refusal=refusal,
            ) from None
        usage = {**usage, "rejected_attempts": [first_usage]}
    if in_prompt:
        result = with_unowned_scores(result, schema)
    try:
        jsonschema.validate(result, schema)
    except jsonschema.ValidationError as error:
        raise EngineError(
            "review engine result did not match the required schema "
            f"({error.validator})"
        ) from error
    except jsonschema.SchemaError as error:
        raise EngineError("review result schema is invalid") from error
    return result, usage


def execute(
    prompt: str,
    *,
    engine: str,
    command: str | None,
    model: str | None,
    cwd: Path,
    schema: dict[str, Any],
    raw_path: Path,
    reasoning_effort: str | None = None,
    allow_network: bool = False,
    libraries: Path | None = None,
    prompt_cache_key: str | None = None,
    schema_in_prompt: bool = False,
    cache_breakpoints: Sequence[int] = (),
    step: str | None = None,
    raw_location: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run one engine pass, exposing every expected failure as a `PassFailure`.

    `step` names the pass in a failure (by default `raw_path`'s stem), and
    `raw_location` says where an operator finds the raw output, as a phrase
    such as "in artifact X at Y" (by default "at `raw_path`"). Whatever output
    the engine produced is in `raw_path` before the failure is raised.
    """
    evidence = PassEvidence()
    try:
        return _execute(
            prompt,
            engine=engine,
            command=command,
            model=model,
            cwd=cwd,
            schema=schema,
            raw_path=raw_path,
            evidence=evidence,
            reasoning_effort=reasoning_effort,
            allow_network=allow_network,
            libraries=libraries,
            prompt_cache_key=prompt_cache_key,
            schema_in_prompt=schema_in_prompt,
            cache_breakpoints=cache_breakpoints,
        )
    except (EngineError, OSError, UnicodeError) as error:
        if isinstance(error, EngineError):
            reason = error.summary if isinstance(error, EngineProcessError) else str(error)
            detail = error.detail if isinstance(error, EngineProcessError) else None
        else:
            reason, detail = f"review engine I/O failed: {error}", None
        saved = evidence.output is not None and _keep_failed_output(raw_path, evidence.output)
        raise PassFailure(
            reason,
            step=step or raw_path.stem,
            engine=f"{engine}:{model}" if model else engine,
            error_class=getattr(error, "error_class", ENGINE_FAULT),
            exit_status=evidence.exit_status,
            output=evidence.output,
            raw_location=(raw_location or f"at {raw_path}") if saved else None,
            detail=detail,
            retried=evidence.retried,
        ) from error


def _keep_failed_output(raw_path: Path, output: str) -> bool:
    """Write a failed pass's output to `raw_path`, unless that path is unsafe."""
    try:
        if raw_path.is_symlink() or (raw_path.exists() and not raw_path.is_file()):
            return False
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_text(output, encoding="utf-8", errors="replace")
        return True
    except OSError:
        return False
