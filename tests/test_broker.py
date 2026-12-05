"""What the loopback model broker refuses, and what the namespace never holds.

These are the regressions for the one property the boundary exists for: a
review of an attacker-authored repository must not be able to come away with a
credential that still works afterwards. Most of it runs against a fake local
provider, so proving the wire protocol costs no model tokens. Two of them run
the real namespace and real pinned Codex, because a boundary that is only ever
tested against a simplified fixture is a boundary nobody has tested.
"""

from __future__ import annotations

import contextlib
import http.client
import http.server
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from test_cli import UsesCapabilities

from palomar_reviewer import broker, engine

UPSTREAM_CANARY = "sk-palomar-canary-upstream-key-0123456789"
CAPABILITY = "capability-for-exactly-one-pass"
MODEL = "gpt-5.6-sol"
# Production runs a model pinned Codex has its own catalog entry for.
PRODUCTION_MODEL = "gpt-6.2-sol"
USAGE = {
    "input_tokens": 1000,
    "input_tokens_details": {"cached_tokens": 400},
    "output_tokens": 200,
    "output_tokens_details": {"reasoning_tokens": 50},
    "total_tokens": 1200,
}


def sse(events: list[dict]) -> bytes:
    return "".join(
        f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events
    ).encode("utf-8")


def completed_stream(text: str = '{"ok":true}', usage: dict | None = None) -> bytes:
    return sse(
        [
            {"type": "response.created", "response": {"id": "resp_1"}},
            {
                "type": "response.output_item.done",
                "item": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}],
                },
            },
            {
                "type": "response.completed",
                "response": {"id": "resp_1", "usage": USAGE if usage is None else usage},
            },
        ]
    )


def send_stream(handler: BaseHTTPRequestHandler, payload: bytes, *, status: int = 200) -> None:
    handler.send_response(status)
    handler.send_header("content-type", "text/event-stream")
    handler.send_header("content-length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)


class FakeUpstream:
    """A local stand-in for the provider, so nothing here spends model tokens."""

    def __init__(self, respond=None) -> None:
        self.requests: list[dict] = []
        self.respond = respond or (lambda handler: send_stream(handler, completed_stream()))
        upstream = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(length)
                upstream.requests.append(
                    {
                        "path": self.path,
                        "headers": {name.lower(): value for name, value in self.headers.items()},
                        "body": body,
                    }
                )
                upstream.respond(self)

            def log_message(self, *args) -> None:
                return

        class Server(ThreadingHTTPServer):
            # Several tests make this end of the connection fail on purpose.
            # The traceback socketserver would print is the test working.
            def handle_error(self, request, client_address) -> None:
                return

        self._server = Server(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True

    def __enter__(self) -> FakeUpstream:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_exception) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"


@contextlib.contextmanager
def running_broker(policy: broker.BrokerPolicy, *, capability: str = CAPABILITY):
    """The real broker, served in this process so a test can hold its ledger."""
    server, ledger = broker.build_server(
        policy=policy, capability=capability, upstream_key=UPSTREAM_CANARY
    )
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", ledger, server
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=10)


def request(
    base: str,
    *,
    capability: str | None = CAPABILITY,
    body: dict | bytes | None = None,
    path: str = broker.RESPONSES_PATH,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    duplicate_capability: bool = False,
    chunked: bool = False,
    declared_length: int | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    """One call at the broker, from where a process in the namespace stands."""
    host = base.split("//", 1)[1]
    payload = body if isinstance(body, bytes) else json.dumps(
        {"model": MODEL, "stream": True, "store": False} if body is None else body
    ).encode("utf-8")
    connection = http.client.HTTPConnection(host, timeout=timeout)
    try:
        connection.putrequest(method, path, skip_accept_encoding=True)
        if capability is not None:
            connection.putheader("authorization", f"Bearer {capability}")
            if duplicate_capability:
                connection.putheader("authorization", f"Bearer {capability}")
        connection.putheader("content-type", "application/json")
        for name, value in (headers or {}).items():
            connection.putheader(name, value)
        if chunked:
            connection.putheader("transfer-encoding", "chunked")
        else:
            connection.putheader(
                "content-length", str(len(payload) if declared_length is None else declared_length)
            )
        connection.endheaders()
        connection.send(payload)
        response = connection.getresponse()
        try:
            content = response.read()
        except http.client.HTTPException:
            content = b""
        return response.status, {k.lower(): v for k, v in response.getheaders()}, content
    finally:
        connection.close()


class UpstreamOriginTests(unittest.TestCase):
    def test_only_the_provider_or_a_loopback_upstream_is_permitted(self):
        self.assertEqual(
            broker.upstream_origin("https://api.openai.com"), (True, "api.openai.com", 443)
        )
        self.assertEqual(broker.upstream_origin("http://127.0.0.1:8123"), (False, "127.0.0.1", 8123))
        for refused in (
            "http://api.openai.com",
            "http://10.0.0.1:8080",
            "ftp://api.openai.com",
            "api.openai.com",
            "https://api.openai.com/v1/responses",
            # An https origin is not enough: the key goes to the provider or
            # nowhere, whatever a deployment environment was told to say.
            "https://example.com",
            "https://api-openai.com",
            "https://api.openai.com.attacker.example",
            "",
        ):
            with self.subTest(origin=refused):
                with self.assertRaises(broker.BrokerError):
                    broker.upstream_origin(refused)

    def test_the_default_upstream_is_the_provider_and_the_seam_is_validated(self):
        self.assertEqual(broker.configured_upstream_origin({}), broker.DEFAULT_UPSTREAM_ORIGIN)
        self.assertEqual(
            broker.configured_upstream_origin(
                {broker.UPSTREAM_ORIGIN_ENV: "http://127.0.0.1:9999"}
            ),
            "http://127.0.0.1:9999",
        )
        for refused in ("http://example.com", "https://example.com"):
            with self.subTest(origin=refused):
                with self.assertRaises(broker.BrokerError):
                    broker.configured_upstream_origin({broker.UPSTREAM_ORIGIN_ENV: refused})


class BrokerEnvironmentTests(unittest.TestCase):
    def test_the_broker_child_inherits_no_operator_credential(self):
        environment = broker.broker_environment(
            {
                "PATH": "/usr/bin",
                "LANG": "C.UTF-8",
                "GH_TOKEN": "github-token",
                "GITHUB_TOKEN": "github-token",
                "PALOMAR_ARCHIVE_TOKEN": "archive-token",
                "PALOMAR_ALLOW_STATE_WRITES": "1",
                "OPENAI_API_KEY": UPSTREAM_CANARY,
                broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                "HOME": "/home/operator",
            }
        )
        self.assertEqual(environment["PATH"], "/usr/bin")
        self.assertEqual(
            set(environment) - {"PYTHONPATH"},
            {"PATH", "LANG"},
        )
        self.assertNotIn(UPSTREAM_CANARY, json.dumps(environment))

    def test_the_upstream_key_is_never_an_environment_value_of_the_child(self):
        # Read from the running child's own /proc, not from what this test
        # asked for: the point is what the process holds, not what was meant.
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            with broker.started_broker(policy=policy, upstream_key=UPSTREAM_CANARY) as running:
                environ = Path(f"/proc/{running.pid}/environ").read_bytes()
                argv = Path(f"/proc/{running.pid}/cmdline").read_bytes()
        for held in (environ, argv):
            self.assertNotIn(UPSTREAM_CANARY.encode("utf-8"), held)
            self.assertNotIn(running.capability.encode("utf-8"), held)
            self.assertNotIn(b"GH_TOKEN", held)
            self.assertNotIn(b"PALOMAR_ARCHIVE_TOKEN", held)


class ForwardingTests(unittest.TestCase):
    def test_the_capability_is_replaced_by_the_upstream_authorization(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(
                model=MODEL, reasoning_effort="high", upstream_origin=upstream.origin
            )
            with running_broker(policy) as (base, ledger, _server):
                status, headers, body = request(
                    base,
                    body={
                        "model": MODEL,
                        "stream": True,
                        "store": False,
                        "reasoning": {"effort": "high"},
                    },
                    headers={
                        "accept": "text/event-stream",
                        "x-codex-window-id": "window-1",
                        "x-smuggled-header": "should not reach the provider",
                    },
                )
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "text/event-stream")
        self.assertEqual(body, completed_stream())
        self.assertEqual(len(upstream.requests), 1)
        forwarded = upstream.requests[0]
        self.assertEqual(forwarded["path"], broker.RESPONSES_PATH)
        self.assertEqual(forwarded["headers"]["authorization"], f"Bearer {UPSTREAM_CANARY}")
        self.assertEqual(forwarded["headers"]["x-codex-window-id"], "window-1")
        self.assertNotIn("x-smuggled-header", forwarded["headers"])
        self.assertNotIn(CAPABILITY, json.dumps(forwarded["headers"]))
        summary = ledger.summary()
        self.assertEqual(summary["forwarded_requests"], 1)
        self.assertEqual(summary["input_tokens"], 1000)
        self.assertEqual(summary["cached_input_tokens"], 400)
        self.assertEqual(summary["output_tokens"], 200)
        self.assertEqual(summary["refusals"], {})
        self.assertGreater(summary["estimated_usd"], 0)

    def test_a_configured_cache_key_replaces_the_clients_own(self):
        key = "palomar-0123456789abcdef"
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(
                model=MODEL, upstream_origin=upstream.origin, prompt_cache_key=key
            )
            sent = {
                "model": MODEL,
                "stream": True,
                "store": False,
                "prompt_cache_key": "a-per-session-key",
                "input": [{"type": "message", "content": "∀ x, x = x \ud800"}],
                "temperature": 0.5,
            }
            with running_broker(policy) as (base, ledger, _server):
                status, _headers, _body = request(base, body=sent)
                without = {key: value for key, value in sent.items() if key != "prompt_cache_key"}
                self.assertEqual(request(base, body=without)[0], 200)
                unrepresentable = b'{"model":"%s","stream":true,"store":false,"x":NaN}' % (
                    MODEL.encode()
                )
                self.assertEqual(request(base, body=unrepresentable)[0], 403)
        self.assertEqual(status, 200)
        self.assertEqual(len(upstream.requests), 2)
        for forwarded in upstream.requests:
            received = json.loads(forwarded["body"])
            self.assertEqual(received["prompt_cache_key"], key)
            self.assertEqual(int(forwarded["headers"]["content-length"]), len(forwarded["body"]))
            forwarded["body"].decode("ascii")
        self.assertEqual(json.loads(upstream.requests[0]["body"]), {**sent, "prompt_cache_key": key})
        self.assertEqual(ledger.summary()["refusals"], {"unforwardable request body": 1})

    def test_a_cache_key_makes_what_codex_invents_per_process_the_same(self):
        key = "palomar-0123456789abcdef"

        def sent(session, ids):
            body = {
                "model": MODEL,
                "stream": True,
                "store": False,
                "client_metadata": {"session_id": session, "installation_id": session},
                "input": [
                    {"type": "additional_tools", "id": f"at_{ids[0]}", "tools": []},
                    {"type": "message", "id": f"msg_{ids[1]}", "role": "user", "content": "a"},
                    {"type": "message", "id": f"msg_{ids[2]}", "role": "user", "content": "a"},
                    {"type": "reasoning", "id": "rs_68ab0123", "encrypted_content": "e"},
                    {"type": "function_call_output", "call_id": "call_1", "output": "o"},
                ],
            }
            headers = {
                "session-id": session,
                "thread-id": session,
                "x-client-request-id": session,
                "x-codex-window-id": f"{session}:2",
                "x-codex-turn-metadata": json.dumps({"session_id": session}),
                "x-codex-turn-state": "sticky-from-the-provider",
            }
            return body, headers

        first = ("01a2385f-b41e-7cc1-a165-d2f7877506fd", "01a2385f-b41e-7cc1-a165-d34eca4be49d",
                 "01a2385f-b41e-7cc1-a165-d34eca4be49e")
        second = ("01a2385f-ca6d-7931-9352-8bf3ed1f15b9", "01a2385f-ca6d-7931-9352-8c4729c8ced9",
                  "01a2385f-ca6d-7931-9352-8c4729c8ceda")
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(
                model=MODEL, upstream_origin=upstream.origin, prompt_cache_key=key
            )
            with running_broker(policy) as (base, _ledger, _server):
                for session, ids in (
                    ("01a2385f-b403-78d2-b724-6f02a7f5a249", first),
                    ("01a2385f-ca62-7f52-900e-1a222e0b6997", second),
                ):
                    body, headers = sent(session, ids)
                    self.assertEqual(request(base, body=body, headers=headers)[0], 200)
        one, two = upstream.requests
        self.assertEqual(one["body"], two["body"])
        received = json.loads(one["body"])
        self.assertNotIn("client_metadata", received)
        ids = [item.get("id") for item in received["input"]]
        self.assertRegex(ids[0], r"\Aat_[0-9a-f]{8}-[0-9a-f]{4}-7")
        self.assertRegex(ids[1], r"\Amsg_[0-9a-f]{8}-[0-9a-f]{4}-7")
        self.assertNotIn(ids[0].removeprefix("at_"), first + second)
        # Identical items at different positions keep different ids.
        self.assertNotEqual(ids[1], ids[2])
        # What the provider assigned, and the call pairing, are left alone.
        self.assertEqual(ids[3], "rs_68ab0123")
        self.assertEqual(received["input"][4]["call_id"], "call_1")
        for name in ("session-id", "thread-id", "x-client-request-id", "x-codex-window-id"):
            self.assertEqual(one["headers"][name], two["headers"][name])
        session = broker.derived_uuid("session", key)
        self.assertEqual(one["headers"]["session-id"], session)
        self.assertEqual(one["headers"]["x-codex-window-id"], f"{session}:2")
        self.assertNotIn("x-codex-turn-metadata", one["headers"])
        self.assertEqual(one["headers"]["x-codex-turn-state"], "sticky-from-the-provider")
        # A different cache key is a different session.
        self.assertNotEqual(broker.derived_uuid("session", key + "x"), session)

    def test_cache_breakpoints_split_only_the_prompt_they_were_computed_for(self):
        """The provider saves a prefix only at a breakpoint, so the shared part ends in one."""
        key = "palomar-0123456789abcdef"
        prompt = "shared policy\nshared evidence\nthis pass's own task ∀"
        offsets = (len("shared policy"), len("shared policy\nshared evidence"))
        breakpoints = tuple(
            (offset, broker.text_prefix_digest(prompt[:offset])) for offset in offsets
        )

        def body(text):
            return {
                "model": MODEL,
                "stream": True,
                "store": False,
                "input": [
                    {"type": "message", "role": "developer",
                     "content": [{"type": "input_text", "text": prompt}]},
                    {"type": "message", "role": "user",
                     "content": [{"type": "input_text", "text": text}]},
                ],
            }

        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(
                model=MODEL,
                upstream_origin=upstream.origin,
                prompt_cache_key=key,
                cache_breakpoints=breakpoints,
            )
            with running_broker(policy) as (base, _ledger, _server):
                for text in (prompt, prompt + "\n# Required result", "another policy"):
                    self.assertEqual(request(base, body=body(text))[0], 200)
        marked, extended, other = (
            json.loads(seen["body"])["input"] for seen in upstream.requests
        )
        breakpoint = {"mode": "explicit"}
        self.assertEqual(
            marked[1]["content"],
            [
                {"type": "input_text", "text": "shared policy",
                 "prompt_cache_breakpoint": breakpoint},
                {"type": "input_text", "text": "\nshared evidence",
                 "prompt_cache_breakpoint": breakpoint},
                {"type": "input_text", "text": "\nthis pass's own task ∀"},
            ],
        )
        # The model reads the same text; only the provider's cache sees blocks.
        self.assertEqual("".join(block["text"] for block in marked[1]["content"]), prompt)
        self.assertEqual(extended[1]["content"][:2], marked[1]["content"][:2])
        # Only a user message, and only a text the digests name, is split.
        self.assertEqual(marked[0], body(prompt)["input"][0])
        self.assertEqual(other[1], body("another policy")["input"][1])

    def test_cache_breakpoints_are_few_increasing_and_need_a_cache_key(self):
        digest = "0" * 64
        for breakpoints in (
            ((0, digest),),
            ((5, digest), (5, digest)),
            ((9, digest), (5, digest)),
            ((5, "not a digest"),),
            ((5.0, digest),),
            tuple((offset, digest) for offset in range(1, 5)),
        ):
            with self.subTest(breakpoints=breakpoints), self.assertRaises(broker.BrokerError):
                broker.BrokerPolicy(
                    model=MODEL, prompt_cache_key="palomar-a", cache_breakpoints=breakpoints
                )
        with self.assertRaisesRegex(broker.BrokerError, "cache key"):
            broker.BrokerPolicy(model=MODEL, cache_breakpoints=((5, digest),))
        policy = broker.BrokerPolicy(
            model=MODEL, prompt_cache_key="palomar-a", cache_breakpoints=((5, digest), (9, digest))
        )
        self.assertEqual(broker.BrokerPolicy.from_json(json.loads(json.dumps(policy.as_json()))), policy)

    def test_without_a_cache_key_the_clients_bytes_are_forwarded(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            sent = b'{"model": "%s", "stream": true, "store": false, "prompt_cache_key": "s"}' % (
                MODEL.encode()
            )
            with running_broker(policy) as (base, _ledger, _server):
                self.assertEqual(request(base, body=sent)[0], 200)
        self.assertEqual(upstream.requests[0]["body"], sent)

    def test_a_cache_key_must_be_a_short_printable_token(self):
        for key in ("", "has space", "x" * 65, "quote\"", "line\nbreak", 7):
            with self.subTest(key=key), self.assertRaisesRegex(broker.BrokerError, "cache key"):
                broker.BrokerPolicy(model=MODEL, prompt_cache_key=key)
        policy = broker.BrokerPolicy(model=MODEL, prompt_cache_key="palomar-abc:1.2_3")
        self.assertEqual(broker.BrokerPolicy.from_json(policy.as_json()), policy)

    def test_the_stream_reaches_the_client_before_it_has_finished(self):
        """A boundary that buffered the answer whole would stall every pass."""
        released = threading.Event()

        def respond(handler):
            handler.send_response(200)
            handler.send_header("content-type", "text/event-stream")
            handler.send_header("transfer-encoding", "chunked")
            handler.end_headers()
            first = b"event: response.created\ndata: {}\n\n"
            handler.wfile.write(b"%x\r\n" % len(first) + first + b"\r\n")
            handler.wfile.flush()
            released.wait(10)
            rest = completed_stream()
            handler.wfile.write(b"%x\r\n" % len(rest) + rest + b"\r\n")
            handler.wfile.write(b"0\r\n\r\n")
            handler.wfile.flush()

        with FakeUpstream(respond) as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            with running_broker(policy) as (base, ledger, _server):
                host = base.split("//", 1)[1]
                connection = http.client.HTTPConnection(host, timeout=30)
                connection.request(
                    "POST",
                    broker.RESPONSES_PATH,
                    body=json.dumps(
                        {"model": MODEL, "stream": True, "store": False}
                    ).encode("utf-8"),
                    headers={"authorization": f"Bearer {CAPABILITY}"},
                )
                response = connection.getresponse()
                early = response.read1(4096)
                released.set()
                rest = response.read()
                connection.close()
        self.assertIn(b"response.created", early)
        self.assertNotIn(b"response.completed", early)
        self.assertIn(b"response.completed", rest)
        self.assertEqual(ledger.summary()["input_tokens"], 1000)


class RefusalTests(unittest.TestCase):
    def setUp(self):
        self.upstream = FakeUpstream()
        self.upstream.__enter__()
        self.addCleanup(self.upstream.__exit__, None, None, None)

    def policy(self, **overrides) -> broker.BrokerPolicy:
        return broker.BrokerPolicy(
            model=MODEL, upstream_origin=self.upstream.origin, **overrides
        )

    def test_a_wrong_missing_or_duplicated_capability_never_reaches_the_provider(self):
        with running_broker(self.policy()) as (base, ledger, _server):
            for name, kwargs in (
                ("wrong", {"capability": "not-the-capability"}),
                ("missing", {"capability": None}),
                ("prefix", {"capability": CAPABILITY[:-1]}),
                ("extended", {"capability": CAPABILITY + "x"}),
                ("duplicated", {"duplicate_capability": True}),
            ):
                with self.subTest(capability=name):
                    status, _headers, body = request(base, **kwargs)
                    self.assertEqual(status, 401)
                    self.assertNotIn(CAPABILITY.encode("utf-8"), body)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(ledger.summary()["refusals"]["bad capability"], 5)

    def test_only_the_pinned_responses_call_is_served(self):
        with running_broker(self.policy()) as (base, ledger, _server):
            for path, expected in (
                ("/v1/responses?store=true", 404),
                ("/v1/chat/completions", 404),
                ("/v1/models", 404),
                ("/", 404),
                ("/v1/responses/../v1/responses", 404),
            ):
                with self.subTest(path=path):
                    status, _headers, _body = request(base, path=path)
                    self.assertEqual(status, expected)
            for method in ("GET", "PUT", "DELETE", "OPTIONS", "PATCH"):
                with self.subTest(method=method):
                    status, _headers, _body = request(base, method=method)
                    self.assertIn(status, (405, 501))
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(ledger.summary()["forwarded_requests"], 0)

    def test_only_the_request_pinned_codex_makes_is_served(self):
        policy = broker.BrokerPolicy(
            model=MODEL, reasoning_effort="high", upstream_origin=self.upstream.origin
        )
        # Exactly what pinned Codex puts on the wire, `store: false` included:
        # every one of its Responses calls carries the field explicitly.
        pinned = {
            "model": MODEL,
            "stream": True,
            "store": False,
            "reasoning": {"effort": "high"},
        }
        with running_broker(policy) as (base, ledger, _server):
            for name, body in (
                ("another model", {**pinned, "model": "gpt-4o"}),
                ("no model", {"stream": True}),
                ("not streamed", {**pinned, "stream": False}),
                ("another effort", {**pinned, "reasoning": {"effort": "low"}}),
                ("no effort at all", {"model": MODEL, "stream": True, "store": False}),
                ("not an object", [{"model": MODEL}]),
                ("a stored response", {**pinned, "store": True}),
                ("a background response", {**pinned, "background": True}),
                ("priority processing", {**pinned, "service_tier": "Priority"}),
                ("a continued response", {**pinned, "previous_response_id": "resp_1"}),
                ("a stored prompt", {**pinned, "prompt": {"id": "pmpt_1"}}),
                ("a hosted web search tool", {**pinned, "tools": [{"type": "web_search"}]}),
                (
                    "a hosted tool beside a client one",
                    {**pinned, "tools": [{"type": "function", "name": "shell"}, {"type": "mcp"}]},
                ),
                ("tools that are not a list", {**pinned, "tools": "all"}),
            ):
                with self.subTest(request=name):
                    status, _headers, _body = request(base, body=body)
                    self.assertEqual(status, 403)
            status, _headers, _body = request(base, body=b"{not json")
            self.assertEqual(status, 403)
        self.assertEqual(self.upstream.requests, [])
        refusals = ledger.summary()["refusals"]
        self.assertEqual(refusals["unexpected model"], 2)
        self.assertEqual(refusals["unexpected stream mode"], 1)
        self.assertEqual(refusals["unexpected reasoning effort"], 2)
        self.assertEqual(refusals["unparsable request body"], 2)
        self.assertEqual(refusals["unexpected store mode"], 1)
        self.assertEqual(refusals["unexpected background"], 1)
        self.assertEqual(refusals["unexpected service tier"], 1)
        self.assertEqual(refusals["unexpected previous_response_id"], 1)
        self.assertEqual(refusals["unexpected prompt"], 1)
        self.assertEqual(refusals["unexpected tools"], 3)

    def test_a_client_run_tool_list_is_served(self):
        with running_broker(self.policy()) as (base, _ledger, _server):
            status, _headers, _body = request(
                base,
                body={
                    "model": MODEL,
                    "stream": True,
                    "store": False,
                    "tools": [{"type": "function", "name": "shell"}, {"type": "custom", "name": "exec"}],
                },
            )
        self.assertEqual(status, 200)
        self.assertEqual(len(self.upstream.requests), 1)

    # The shape pinned Codex sends for a model whose catalog entry uses
    # Responses Lite: no `tools` field, its tools grouped into namespaces in an
    # `additional_tools` input item.
    LITE_TOOLS = {
        "type": "additional_tools",
        "role": "developer",
        "tools": [
            {
                "type": "namespace",
                "name": "functions",
                "tools": [
                    {"type": "custom", "name": "exec", "format": {"type": "grammar"}},
                    {
                        "type": "function",
                        "name": "wait",
                        "parameters": {"type": "object", "properties": {"tools": {"type": "string"}}},
                    },
                ],
            },
            {"type": "namespace", "name": "clock", "tools": [{"type": "function", "name": "sleep"}]},
        ],
    }

    def lite(self, additional: dict | None = None, **fields) -> dict:
        return {
            "model": MODEL,
            "stream": True,
            "store": False,
            "tool_choice": "auto",
            "input": [
                additional or self.LITE_TOOLS,
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "x"}]},
            ],
            **fields,
        }

    def test_a_responses_lite_request_with_client_run_tools_is_served(self):
        with running_broker(self.policy()) as (base, ledger, _server):
            status, _headers, _body = request(base, body=self.lite())
        self.assertEqual(status, 200)
        self.assertEqual(ledger.summary()["refusals"], {})
        self.assertEqual(len(self.upstream.requests), 1)

    def test_a_hosted_tool_is_refused_wherever_the_request_carries_it(self):
        hosted = {"type": "web_search"}
        namespace = self.LITE_TOOLS["tools"][0]
        with running_broker(self.policy()) as (base, ledger, _server):
            for name, body in (
                (
                    "beside the namespaces",
                    self.lite({**self.LITE_TOOLS, "tools": [*self.LITE_TOOLS["tools"], hosted]}),
                ),
                (
                    "inside a namespace",
                    self.lite(
                        {
                            **self.LITE_TOOLS,
                            "tools": [{**namespace, "tools": [*namespace["tools"], hosted]}],
                        }
                    ),
                ),
                (
                    "in a later input item",
                    {
                        **self.lite(),
                        "input": [
                            *self.lite()["input"],
                            {"type": "tool_search_output", "tools": [{"type": "mcp"}]},
                        ],
                    },
                ),
                (
                    "a namespace with no tool list",
                    self.lite({**self.LITE_TOOLS, "tools": [{"type": "namespace"}]}),
                ),
                (
                    "a tool list that is not a list",
                    self.lite({**self.LITE_TOOLS, "tools": {"type": "custom"}}),
                ),
                ("a hosted tool choice", self.lite(tool_choice={"type": "web_search"})),
                ("a named tool choice", self.lite(tool_choice="web_search")),
                ("a top-level hosted tool beside Lite input", self.lite(tools=[hosted])),
            ):
                with self.subTest(request=name):
                    status, _headers, _body = request(base, body=body)
                    self.assertEqual(status, 403)
        self.assertEqual(self.upstream.requests, [])
        self.assertEqual(ledger.summary()["refusals"], {"unexpected tools": 8})

    def test_an_output_schema_or_parameter_named_tools_is_not_a_tool_list(self):
        schema = {"type": "object", "properties": {"tools": {"type": "array"}}}
        body = self.lite(text={"format": {"type": "json_schema", "schema": schema}})
        with running_broker(self.policy()) as (base, _ledger, _server):
            status, _headers, _body = request(base, body=body)
        self.assertEqual(status, 200)

    def test_only_an_explicit_store_false_reaches_the_provider(self):
        """Omitting `store` asks for the provider default, not for none.

        The provider keeps a response it was not told to discard for at least
        thirty days, so the
        containment claim cannot rest on a client that happens to send the
        field. Every request that does not carry `store` explicitly false is
        refused, including the one that leaves it out.
        """
        served = {"model": MODEL, "stream": True, "store": False}
        with running_broker(self.policy()) as (base, ledger, _server):
            for name, store in (
                ("omitted", ...),
                ("null", None),
                ("stored", True),
                ("the string false", "false"),
                ("the number zero", 0),
            ):
                with self.subTest(store=name):
                    body = dict(served)
                    if store is ...:
                        del body["store"]
                    else:
                        body["store"] = store
                    status, _headers, _body = request(base, body=body)
                    self.assertEqual(status, 403)
            self.assertEqual(request(base, body=served)[0], 200)
        self.assertEqual(len(self.upstream.requests), 1)
        self.assertEqual(json.loads(self.upstream.requests[0]["body"])["store"], False)
        self.assertEqual(ledger.summary()["refusals"], {"unexpected store mode": 5})

    def test_a_field_named_twice_is_refused_rather_than_read_one_way(self):
        """The broker judges the parsed object and forwards the original bytes.

        Python keeps the last value for a duplicate name. A provider that keeps
        the first would read a different request out of the same bytes than the
        one this approved, so the body that can be read two ways is refused
        instead, in either order and at any depth, and whether or not the
        second name arrives escaped.
        """
        # Written as bytes, because a duplicate name is not something a `dict`
        # can carry: it only exists on the wire.
        head = f'"model": "{MODEL}", "stream": true, '
        with running_broker(self.policy()) as (base, ledger, _server):
            for name, tail in (
                ("stored last", '"store": true, "store": false'),
                ("stored first", '"store": false, "store": true'),
                ("an escaped name", '"store": false, "\\u0073tore": true'),
                (
                    "a nested duplicate",
                    '"store": false, "text": {"verbosity": "low", "verbosity": "high"}',
                ),
                (
                    "a duplicate the policy never reads",
                    '"store": false, "include": [], "include": []',
                ),
            ):
                with self.subTest(body=name):
                    body = ("{" + head + tail + "}").encode("utf-8")
                    status, _headers, _body = request(base, body=body)
                    self.assertEqual(status, 403)
                    self.assertEqual(self.upstream.requests, [])
            served = ("{" + head + '"store": false}').encode("utf-8")
            self.assertEqual(request(base, body=served)[0], 200)
        self.assertEqual(len(self.upstream.requests), 1)
        self.assertEqual(ledger.summary()["refusals"], {"duplicate request field": 5})

    def test_an_oversized_or_undeclared_body_is_refused_unread(self):
        with running_broker(self.policy(max_request_bytes=512)) as (base, ledger, _server):
            status, _headers, _body = request(base, body=b"x" * 1024)
            self.assertEqual(status, 413)
            status, _headers, _body = request(base, chunked=True)
            self.assertEqual(status, 411)
        self.assertEqual(self.upstream.requests, [])
        refusals = ledger.summary()["refusals"]
        self.assertEqual(refusals["oversized request body"], 1)
        self.assertEqual(refusals["chunked request"], 1)

    def test_the_pass_is_bounded_by_requests_tokens_and_spend(self):
        for limit, reason in (
            ({"max_requests": 1}, "request ceiling reached"),
            ({"max_total_tokens": 100}, "token ceiling reached"),
            ({"max_spend_usd": 0.001}, "spend ceiling reached"),
        ):
            with self.subTest(limit=reason):
                self.upstream.requests.clear()
                with running_broker(self.policy(**limit)) as (base, ledger, _server):
                    self.assertEqual(request(base)[0], 200)
                    status, _headers, body = request(base)
                self.assertEqual(status, 403)
                self.assertIn(b"bounded", body)
                self.assertEqual(len(self.upstream.requests), 1)
                self.assertEqual(ledger.summary()["refusals"][reason], 1)

    def test_concurrent_requests_beyond_the_ceiling_are_refused(self):
        holding = threading.Event()

        def respond(handler):
            holding.wait(10)
            send_stream(handler, completed_stream())

        self.upstream.respond = respond
        results: list[int] = []
        with running_broker(self.policy(max_concurrent_requests=1)) as (base, ledger, _server):
            first = threading.Thread(target=lambda: results.append(request(base)[0]))
            first.start()
            # The first request is inside the broker and waiting on the fake
            # provider by the time the second arrives.
            time.sleep(0.5)
            second = request(base)[0]
            holding.set()
            first.join(timeout=20)
        self.assertEqual(second, 403)
        self.assertEqual(results, [200])
        self.assertEqual(ledger.summary()["refusals"]["too many concurrent requests"], 1)

    def test_an_oversized_response_is_cut_off_rather_than_relayed(self):
        self.upstream.respond = lambda handler: send_stream(handler, b"d" * 100_000)
        with running_broker(self.policy(max_response_bytes=1024)) as (base, ledger, _server):
            _status, _headers, body = request(base)
        self.assertLess(len(body), 100_000)
        self.assertEqual(ledger.summary()["refusals"]["oversized response"], 1)

    def test_a_redirect_is_never_followed(self):
        def respond(handler):
            handler.send_response(302)
            handler.send_header("location", "https://elsewhere.example/v1/responses")
            handler.send_header("content-length", "0")
            handler.end_headers()

        self.upstream.respond = respond
        with running_broker(self.policy()) as (base, ledger, _server):
            status, headers, _body = request(base)
        self.assertEqual(status, 502)
        self.assertNotIn("location", headers)
        self.assertEqual(ledger.summary()["refusals"]["upstream redirect"], 1)

    def test_an_upstream_that_stalls_or_disconnects_fails_the_request(self):
        def stall(handler):
            time.sleep(3)
            send_stream(handler, completed_stream())

        self.upstream.respond = stall
        with running_broker(self.policy(read_seconds=0.5)) as (base, ledger, _server):
            status, _headers, _body = request(base)
        self.assertEqual(status, 504)
        self.assertEqual(ledger.summary()["refusals"]["upstream timeout"], 1)

        def hang_up(handler):
            handler.close_connection = True
            handler.wfile.close()

        self.upstream.respond = hang_up
        with running_broker(self.policy()) as (base, ledger, _server):
            status, _headers, _body = request(base)
        self.assertEqual(status, 502)
        self.assertEqual(ledger.summary()["refusals"]["upstream transport failure"], 1)

    def test_a_truncated_stream_is_recorded_rather_than_priced(self):
        def truncated(handler):
            payload = completed_stream()
            handler.send_response(200)
            handler.send_header("content-type", "text/event-stream")
            handler.send_header("content-length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload[: len(payload) // 2])
            handler.wfile.close()

        self.upstream.respond = truncated
        with running_broker(self.policy()) as (base, ledger, _server):
            request(base)
        summary = ledger.summary()
        # Charged the standing estimate rather than nothing: a request whose
        # cost the provider never reported still cost something.
        self.assertEqual(summary["input_tokens"], broker.UNMEASURED_REQUEST_TOKENS["input_tokens"])
        self.assertEqual(summary["responses_without_usage"], 1)
        self.assertGreater(summary["estimated_usd"], 0)
        self.assertEqual(summary["refusals"]["upstream truncated"], 1)

    def test_a_stream_with_malformed_or_absent_usage_is_counted_not_guessed(self):
        self.upstream.respond = lambda handler: send_stream(
            handler,
            sse([{"type": "response.completed", "response": {"usage": {"input_tokens": "many"}}}])
            + b"data: {not json\n\ndata:\n\n",
        )
        with running_broker(self.policy()) as (base, ledger, _server):
            self.assertEqual(request(base)[0], 200)
        summary = ledger.summary()
        self.assertEqual(summary["input_tokens"], broker.UNMEASURED_REQUEST_TOKENS["input_tokens"])
        self.assertEqual(summary["responses_without_usage"], 1)
        self.assertGreater(summary["estimated_usd"], 0)

    def test_usage_is_taken_from_every_terminal_event(self):
        for terminal in ("response.completed", "response.incomplete", "response.failed"):
            with self.subTest(event=terminal):
                self.upstream.respond = lambda handler, terminal=terminal: send_stream(
                    handler,
                    sse([{"type": terminal, "response": {"id": "resp", "usage": USAGE}}]),
                )
                with running_broker(self.policy()) as (base, ledger, _server):
                    self.assertEqual(request(base)[0], 200)
                summary = ledger.summary()
                self.assertEqual(summary["input_tokens"], USAGE["input_tokens"])
                self.assertEqual(summary["responses_without_usage"], 0)

    def test_the_turn_routing_state_is_carried_in_both_directions(self):
        """Pinned Codex replays it, so a turn that loses it loses its cache."""

        def routed(handler):
            payload = completed_stream()
            handler.send_response(200)
            handler.send_header("content-type", "text/event-stream")
            handler.send_header("x-codex-turn-state", "sticky-token")
            handler.send_header("x-request-id", "req_1")
            handler.send_header("x-codex-credits-balance", "4200")
            handler.send_header("content-length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)

        self.upstream.respond = routed
        with running_broker(self.policy()) as (base, _ledger, _server):
            _status, headers, _body = request(base)
            self.assertEqual(headers["x-codex-turn-state"], "sticky-token")
            self.assertEqual(headers["x-request-id"], "req_1")
            # The account's own credit balance is not the namespace's business.
            self.assertNotIn("x-codex-credits-balance", headers)
            request(base, headers={"x-codex-turn-state": "sticky-token"})
        self.assertEqual(
            self.upstream.requests[1]["headers"]["x-codex-turn-state"], "sticky-token"
        )

    def test_an_upstream_error_keeps_its_status_and_loses_its_headers(self):
        def refused(handler):
            payload = b'{"error":{"message":"slow down"}}'
            handler.send_response(429)
            handler.send_header("content-type", "application/json")
            handler.send_header("retry-after", "7")
            handler.send_header("openai-organization", "palomar-private-org")
            handler.send_header("content-length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)

        self.upstream.respond = refused
        with running_broker(self.policy()) as (base, _ledger, _server):
            status, headers, body = request(base)
        self.assertEqual(status, 429)
        self.assertEqual(headers["retry-after"], "7")
        self.assertNotIn("openai-organization", headers)
        self.assertIn(b"slow down", body)


class DiagnosticTests(unittest.TestCase):
    def test_no_diagnostic_repeats_either_credential(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                with running_broker(policy) as (base, ledger, server):
                    request(base, capability="wrong")
                    request(base, body={"model": "gpt-4o", "stream": True})
                    request(base)
                scrub = server.RequestHandlerClass.scrub
        spoken = said.getvalue()
        self.assertIn("refused: bad capability", spoken)
        self.assertNotIn(CAPABILITY, spoken)
        self.assertNotIn(UPSTREAM_CANARY, spoken)
        self.assertNotIn(UPSTREAM_CANARY, json.dumps(ledger.summary()))
        self.assertNotIn(CAPABILITY, json.dumps(ledger.summary()))
        self.assertEqual(
            scrub(f"key {UPSTREAM_CANARY} and capability {CAPABILITY}"),
            "key [redacted] and capability [redacted]",
        )

    def test_the_broker_refuses_to_bind_anything_but_loopback(self):
        policy = broker.BrokerPolicy(model=MODEL)
        for host in ("0.0.0.0", "::", "example.com"):
            with self.subTest(host=host):
                with self.assertRaisesRegex(broker.BrokerError, "binds 127.0.0.1 only"):
                    broker.build_server(
                        policy=policy, capability=CAPABILITY, upstream_key=UPSTREAM_CANARY, host=host
                    )

    def test_a_broker_without_a_model_or_a_credential_does_not_start(self):
        with self.assertRaises(broker.BrokerError):
            broker.BrokerPolicy(model="  ")
        with self.assertRaises(broker.BrokerError):
            broker.build_server(
                policy=broker.BrokerPolicy(model=MODEL), capability="", upstream_key=UPSTREAM_CANARY
            )
        with self.assertRaisesRegex(broker.BrokerError, broker.UPSTREAM_KEY_ENV):
            broker.BrokerProcess(policy=broker.BrokerPolicy(model=MODEL), upstream_key="")


class BrokerProcessTests(unittest.TestCase):
    def test_the_capability_stops_working_when_the_pass_ends(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            with broker.started_broker(policy=policy, upstream_key=UPSTREAM_CANARY) as running:
                base = running.base_url.removesuffix("/v1")
                capability = running.capability
                self.assertGreaterEqual(len(capability), 32)
                self.assertTrue(base.startswith("http://127.0.0.1:"))
                status, _headers, _body = request(base, capability=capability)
                self.assertEqual(status, 200)
            self.assertEqual(running.summary["forwarded_requests"], 1)
            self.assertEqual(running.summary["input_tokens"], 1000)
            with self.assertRaises(OSError):
                request(base, capability=capability, timeout=5)
            # Closing twice is what a `finally` inside a `finally` does.
            self.assertIsNotNone(running.close())
            with self.assertRaises(broker.BrokerError):
                self.fail(f"a stopped broker still has {running.base_url}")

    def test_an_exception_in_the_pass_still_shuts_the_broker_down(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            held = {}
            with self.assertRaises(ZeroDivisionError):
                with broker.started_broker(policy=policy, upstream_key=UPSTREAM_CANARY) as running:
                    held["base"] = running.base_url.removesuffix("/v1")
                    held["capability"] = running.capability
                    held["pid"] = running.pid
                    raise ZeroDivisionError("the pass failed")
            with self.assertRaises(OSError):
                request(held["base"], capability=held["capability"], timeout=5)
            self.assertFalse(Path(f"/proc/{held['pid']}/cmdline").exists())

    def test_a_broker_that_crashes_at_startup_is_a_failure_and_not_a_fallback(self):
        exits = subprocess.Popen(
            [sys.executable, "-c", "raise SystemExit(3)"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        with mock.patch.object(broker.subprocess, "Popen", return_value=exits):
            running = broker.BrokerProcess(
                policy=broker.BrokerPolicy(model=MODEL), upstream_key=UPSTREAM_CANARY
            )
            with self.assertRaises(broker.BrokerError):
                running.start()

    def test_nothing_else_can_take_the_port_when_the_broker_dies(self):
        """The forgery this is here to stop.

        A process in the namespace knows the port and the capability. If the
        broker died and left the port free, that process could listen on it and
        answer the client's retry with a fabricated review, which would arrive
        looking exactly like a model result. The trusted parent binds the port
        and holds it for the whole pass, so a dead broker leaves a port nothing
        can serve on rather than a port going spare.
        """
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            running = broker.BrokerProcess(policy=policy, upstream_key=UPSTREAM_CANARY)
            running.start()
            base = running.base_url.removesuffix("/v1")
            port = int(base.rsplit(":", 1)[1])
            self.assertEqual(request(base, capability=running.capability)[0], 200)

            os.kill(running.pid, 9)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    request(base, capability=running.capability, timeout=2)
                except OSError:
                    # No answer, rather than an answer from something else.
                    break
                time.sleep(0.2)
            else:
                self.fail("the killed broker kept serving")
            forger = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            forger.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.addCleanup(forger.close)
            with self.assertRaises(OSError):
                forger.bind(("127.0.0.1", port))

            # And shutting a dead broker down is not itself a failure.
            self.assertIsNone(running.close())
            self.assertNotEqual(running.exit_status, 0)

        # Once the pass is over the port is released like any other. The killed
        # broker's connection can leave the port in TIME_WAIT, which only
        # SO_REUSEADDR binds through; it still cannot bind over a listener, so
        # this checks the same thing as the forger above, the other way round.
        released = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.addCleanup(released.close)
        released.bind(("127.0.0.1", port))

    def test_idle_connections_cannot_take_every_thread(self):
        """Opening sockets and saying nothing is free for the namespace."""
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            with running_broker(policy) as (base, _ledger, _server):
                host, port = base.split("//", 1)[1].split(":")
                idle = []
                for _ in range(broker.MAX_CONNECTIONS + 8):
                    quiet = socket.create_connection((host, int(port)), timeout=5)
                    self.addCleanup(quiet.close)
                    idle.append(quiet)
                # The cap is on threads, not on the listener: the connections
                # past it are closed rather than served, and the broker is
                # still there once they are gone.
                for quiet in idle:
                    quiet.close()
                self.assertEqual(request(base)[0], 200)

    def test_a_malformed_control_line_starts_nothing(self):
        for line in ("", "not json\n", '{"policy": {}}\n', '{"policy": {"model": ""}}\n'):
            with self.subTest(line=line):
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(broker.serve(io.StringIO(line), out, err), 2)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("palomar-broker", err.getvalue())


class PinnedClientTests(unittest.TestCase):
    def test_ci_and_the_readme_install_the_integrity_locked_codex_release(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        package = json.loads((root / "codex-runtime/package.json").read_text(encoding="utf-8"))
        self.assertEqual(
            package["dependencies"],
            {"@openai/codex": engine.PINNED_CODEX_VERSION},
        )
        for text in (workflow, readme):
            self.assertIn("npm ci", text)
            self.assertIn("--ignore-scripts", text)
        self.assertNotIn("npm install --global @openai/codex", workflow)


class EnginePassTests(unittest.TestCase):
    def test_an_engine_timeout_still_takes_the_broker_with_it(self):
        """The pass may end any way at all; the capability ends with it."""
        with FakeUpstream() as upstream, tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            seen: dict[str, Any] = {}
            real_relay = engine.UnixSocketRelay

            def recording_relay(broker_port):
                seen["base"] = f"http://127.0.0.1:{broker_port}"
                seen["relay"] = real_relay(broker_port)
                return seen["relay"]

            def timed_out(command, **kwargs):
                configured = next(
                    argument for argument in command if "base_url=" in argument
                )
                # Codex is given the namespace's own loopback, never the host port.
                self.assertIn(f"127.0.0.1:{engine.NAMESPACE_BROKER_PORT}", configured)
                # The real broker is alive while the pass runs.
                seen["alive"] = request(seen["base"], capability="anything", timeout=5)
                raise engine.EngineError("codex exec timed out after 7200 seconds")

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                        broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
                    },
                ),
                mock.patch.object(
                    engine, "isolated_command", side_effect=lambda _engine, argv, **_kwargs: argv
                ),
                mock.patch.object(engine, "_run", side_effect=timed_out),
                mock.patch.object(engine, "require_pinned_codex"),
                mock.patch.object(engine, "UnixSocketRelay", side_effect=recording_relay),
            ):
                with self.assertRaisesRegex(engine.EngineError, "timed out"):
                    engine.execute(
                        "prompt",
                        engine="codex",
                        command=None,
                        model=MODEL,
                        cwd=source,
                        schema={"type": "object"},
                        raw_path=root / "raw" / "result.txt",
                    )

        self.assertIsNotNone(seen.get("alive"))
        with self.assertRaises(OSError):
            request(seen["base"], capability="anything", timeout=5)
        self.assertFalse(seen["relay"].directory.exists())


class NamespaceCredentialTests(UsesCapabilities, unittest.TestCase):
    """The real Bubblewrap namespace, searched for a credential it must not hold."""

    # `env` is what the engine was given. The environment of every other
    # process the namespace can see is a separate question, and the one that
    # matters: Bubblewrap's own reaper is PID 1 in here, and it never execs, so
    # `/proc/1/environ` is the environment Bubblewrap was launched with rather
    # than the one `--clearenv` produced.
    PROBE = (
        "echo '=== env'; env; "
        "echo '=== environs'; cat /proc/*/environ 2>/dev/null | tr '\\0' '\\n'; "
        "echo '=== argv'; cat /proc/*/cmdline 2>/dev/null | tr '\\0' '\\n'; "
        "echo '=== paths'; find /home /output /tmp /workspace -maxdepth 6 2>/dev/null; "
        "echo '=== content'; "
        "find /home /output /tmp /workspace -maxdepth 6 -type f -size -64k "
        "-exec cat {} + 2>/dev/null"
    )

    def test_no_reusable_credential_is_reachable_from_inside_the_codex_namespace(self):
        self.require("sandbox", "codex")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            output = root / "output"
            source.mkdir()
            output.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            capability = "capability-the-probe-should-find"
            payload = engine.sandbox_environment_args({broker.CAPABILITY_ENV: capability})
            read_fd, write_fd = os.pipe()
            os.write(write_fd, payload)
            os.close(write_fd)
            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                        # Set as well, precisely because it is what the old
                        # design bound in: if anything still reaches for it,
                        # this test is where that shows up.
                        "OPENAI_API_KEY": UPSTREAM_CANARY,
                        "GH_TOKEN": "github-token-canary",
                    },
                ):
                    command = engine.isolated_command(
                        "codex",
                        engine.codex_arguments(
                            schema_name="schema.json",
                            output_name="message.txt",
                            model=MODEL,
                            reasoning_effort="high",
                            broker_base_url="http://127.0.0.1:1/v1",
                        ),
                        cwd=source,
                        output_dir=output,
                        broker_socket_dir=source.parent,
                        relay_dir=source.parent,
                        secret_args_fd=read_fd,
                    )
                    # Everything about the namespace, with the engine replaced
                    # by a probe of it. Nothing else is changed, and it is
                    # launched the way a pass launches one, so the environment
                    # Bubblewrap itself receives is the real one.
                    separator = command.index("--")
                    probe = [*command[: separator + 1], "/bin/sh", "-c", self.PROBE]
                    namespace = engine._run(probe, pass_fds=(read_fd,), timeout=120).stdout
            finally:
                os.close(read_fd)
        # The probe is looking at the real namespace: the one credential that
        # belongs there is there.
        self.assertIn(capability, namespace)
        self.assertIn(broker.CAPABILITY_ENV, namespace)
        # And nothing that outlives the pass is.
        self.assertNotIn(UPSTREAM_CANARY, namespace)
        self.assertNotIn("github-token-canary", namespace)
        self.assertNotIn("OPENAI_API_KEY", namespace)
        self.assertNotIn("GH_TOKEN", namespace)
        self.assertNotIn("auth.json", namespace)
        # The engine's home holds nothing at all: no credential file, and
        # nothing an earlier pass or the operator's own Codex install left.
        paths = namespace.split("=== paths\n", 1)[1].split("=== content", 1)[0].split()
        self.assertEqual(
            sorted(path for path in paths if path.startswith("/home")),
            ["/home", "/home/reviewer", "/home/reviewer/.claude", "/home/reviewer/.codex"],
        )

    def test_the_namespace_command_carries_no_credential_in_argv(self):
        self.require("sandbox", "codex")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": UPSTREAM_CANARY}):
                command = engine.isolated_command(
                    "codex",
                    engine.codex_arguments(
                        schema_name="schema.json",
                        output_name="message.txt",
                        model=MODEL,
                        reasoning_effort="high",
                        broker_base_url="http://127.0.0.1:1/v1",
                    ),
                    cwd=source,
                    output_dir=root / "output",
                    broker_socket_dir=source.parent,
                    relay_dir=source.parent,
                    secret_args_fd=9,
                )
        rendered = " ".join(command)
        self.assertNotIn(UPSTREAM_CANARY, rendered)
        self.assertNotIn("auth.json", rendered)
        self.assertNotIn("OPENAI_API_KEY", rendered)
        self.assertIn("--clearenv", command)
        self.assertEqual(command[command.index("--args") + 1], "9")
        self.assertLess(command.index("--clearenv"), command.index("--args"))

    def test_the_codex_namespace_reaches_only_the_broker(self):
        """A prompt-injected shell gets the broker and nothing else: no network, no DNS."""
        self.require("sandbox", "codex")

        class Broker(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"broker-reached")

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Broker)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        probe = (
            "import socket, urllib.request\n"
            f"print(urllib.request.urlopen('http://127.0.0.1:{engine.NAMESPACE_BROKER_PORT}/v1', "
            "timeout=10).read().decode())\n"
            f"for target in (('1.1.1.1', 443), ('127.0.0.1', {server.server_address[1]})):\n"
            "    try:\n"
            "        socket.create_connection(target, timeout=3)\n"
            "        print('reached', target)\n"
            "    except OSError:\n"
            "        print('blocked', target)\n"
            "try:\n"
            "    socket.getaddrinfo('api.openai.com', 443)\n"
            "    print('dns-resolved')\n"
            "except OSError:\n"
            "    print('dns-failed')\n"
        )
        with tempfile.TemporaryDirectory() as directory, engine.UnixSocketRelay(
            server.server_address[1]
        ) as relay:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            command = engine.isolated_command(
                "codex", ["codex", "exec"], cwd=source, output_dir=root / "output",
                secret_args_fd=9, broker_socket_dir=relay.socket_dir, relay_dir=relay.relay_dir,
            )
            # The real namespace and relay, with Codex replaced by the probe and
            # no capability channel, since the probe needs none.
            arguments = command.index("--args")
            del command[arguments : arguments + 2]
            bwrap_end = command.index("--")
            interpreter = command[bwrap_end + 1]
            relay_end = command.index("--", bwrap_end + 1)
            probe_command = [*command[: relay_end + 1], interpreter, "-I", "-c", probe]
            output = engine._run(probe_command, timeout=120).stdout
        self.assertNotIn("--share-net", command)
        self.assertIn("broker-reached", output)
        self.assertIn("blocked ('1.1.1.1', 443)", output)
        self.assertIn(f"blocked ('127.0.0.1', {server.server_address[1]})", output)
        self.assertIn("dns-failed", output)

    def test_codex_refuses_to_start_without_the_broker_capability_channel(self):
        self.require("sandbox", "codex")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with self.assertRaisesRegex(engine.EngineError, "loopback model broker"):
                engine.isolated_command(
                    "codex",
                    ["codex", "exec"],
                    cwd=source,
                    output_dir=root / "output",
                )

    def test_the_claude_engine_is_not_a_production_engine(self):
        self.require("sandbox")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(engine.UNBROKERED_CLAUDE_ENV, None)
                with self.assertRaisesRegex(engine.EngineError, "not a production engine"):
                    engine.isolated_command(
                        "claude", ["claude"], cwd=source, output_dir=root / "output"
                    )


class CodexIntegrationTests(UsesCapabilities, unittest.TestCase):
    """Pinned Codex, the real namespace, the real broker, a fake provider."""

    SCHEMA = {
        "type": "object",
        "required": ["step", "summary"],
        "additionalProperties": False,
        "properties": {"step": {"type": "string"}, "summary": {"type": "string"}},
    }
    RESULT = {"step": "metadata", "summary": "the fake provider answered"}

    def responses(self, handler_state: dict):
        def respond(handler):
            handler_state["turns"] += 1
            if handler_state["turns"] == 1:
                # One tool round trip, so the streamed protocol is exercised
                # rather than a single answer that never uses a tool.
                items = [
                    {
                        "type": "response.output_item.done",
                        "item": {
                            "type": "custom_tool_call",
                            "name": "exec",
                            "input": "text('the tool ran')",
                            "call_id": "call_1",
                        },
                    }
                ]
            else:
                items = [
                    {
                        "type": "response.output_item.done",
                        "item": {
                            "type": "message",
                            "role": "assistant",
                            "content": [
                                {"type": "output_text", "text": json.dumps(self.RESULT)}
                            ],
                        },
                    }
                ]
            send_stream(
                handler,
                sse(
                    [
                        {"type": "response.created", "response": {"id": "resp"}},
                        *items,
                        {"type": "response.completed", "response": {"id": "resp", "usage": USAGE}},
                    ]
                ),
            )

        return respond

    def test_a_whole_codex_pass_runs_through_the_broker(self):
        self.require("sandbox", "codex")
        state = {"turns": 0}
        with FakeUpstream(self.responses(state)) as upstream, tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
            with mock.patch.dict(
                os.environ,
                {
                    broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                    broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
                },
            ):
                result, usage = engine.execute(
                    "Return the review result as JSON.",
                    engine="codex",
                    command=None,
                    model=MODEL,
                    cwd=source,
                    schema=self.SCHEMA,
                    raw_path=root / "raw" / "metadata.txt",
                    reasoning_effort="high",
                )
            events = (root / "raw" / "metadata.events.jsonl").read_text(encoding="utf-8")

        self.assertEqual(result, self.RESULT)
        self.assertGreaterEqual(state["turns"], 2)
        self.assertEqual(usage["usage_status"], "recorded")
        summary = usage["broker"]
        self.assertEqual(summary["forwarded_requests"], state["turns"])
        self.assertEqual(summary["refusals"], {})
        self.assertGreater(summary["input_tokens"], 0)
        for seen in upstream.requests:
            self.assertEqual(seen["path"], broker.RESPONSES_PATH)
            self.assertEqual(seen["headers"]["authorization"], f"Bearer {UPSTREAM_CANARY}")
            self.assertEqual(json.loads(seen["body"])["model"], MODEL)
        self.assertIn("turn.completed", events)
        self.assertNotIn(UPSTREAM_CANARY, events)

    def test_the_production_model_is_asked_for_no_reasoning_summary(self):
        """A review reads no summary, so no request asks the provider for one."""
        self.require("sandbox", "codex")
        state = {"turns": 0}

        def respond(handler):
            state["turns"] += 1
            send_stream(
                handler,
                sse(
                    [
                        {"type": "response.created", "response": {"id": "resp"}},
                        {
                            "type": "response.output_item.done",
                            "item": {
                                "type": "message",
                                "role": "assistant",
                                "content": [
                                    {"type": "output_text", "text": json.dumps(self.RESULT)}
                                ],
                            },
                        },
                        {"type": "response.completed", "response": {"id": "resp", "usage": USAGE}},
                    ]
                ),
            )

        with FakeUpstream(respond) as upstream, tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
            with mock.patch.dict(
                os.environ,
                {
                    broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                    broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
                },
            ):
                result, usage = engine.execute(
                    "Return the review result as JSON.",
                    engine="codex",
                    command=None,
                    model=PRODUCTION_MODEL,
                    cwd=source,
                    schema=self.SCHEMA,
                    raw_path=root / "raw" / "metadata.txt",
                    reasoning_effort="medium",
                )

        self.assertEqual(result, self.RESULT)
        self.assertEqual(usage["broker"]["refusals"], {})
        self.assertGreaterEqual(len(upstream.requests), 1)
        for seen in upstream.requests:
            body = json.loads(seen["body"])
            self.assertEqual(body["model"], PRODUCTION_MODEL)
            self.assertEqual(body["reasoning"]["effort"], "medium")
            self.assertNotIn("summary", body["reasoning"])

    def test_the_production_model_runs_code_mode_through_the_broker(self):
        """Pinned Codex's own catalog entry for the production model, end to end.

        The production model is a Responses Lite model in Code Mode: its tools arrive in
        an `additional_tools` input item, and the model's one tool is a
        JavaScript `exec` that calls the shell inside the namespace. The fake
        provider asks for a command, so the round trip proves the tool runs
        there, with the workspace and without a network.
        """
        self.require("sandbox", "codex")
        script = (
            'const r = await tools.exec_command({cmd: "cat README.md; '
            '(curl -sS https://example.com || echo no-network) 2>&1 | tail -1"}); text(r);'
        )
        state = {"turns": 0}

        def respond(handler):
            state["turns"] += 1
            if state["turns"] == 1:
                item = {
                    "type": "custom_tool_call",
                    "name": "exec",
                    "namespace": "functions",
                    "input": script,
                    "call_id": "call_1",
                }
            else:
                item = {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": json.dumps(self.RESULT)}],
                }
            send_stream(
                handler,
                sse(
                    [
                        {"type": "response.created", "response": {"id": "resp"}},
                        {"type": "response.output_item.done", "item": item},
                        {"type": "response.completed", "response": {"id": "resp", "usage": USAGE}},
                    ]
                ),
            )

        with FakeUpstream(respond) as upstream, tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
            with mock.patch.dict(
                os.environ,
                {
                    broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                    broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
                },
            ):
                result, usage = engine.execute(
                    "Return the review result as JSON.",
                    engine="codex",
                    command=None,
                    model=PRODUCTION_MODEL,
                    cwd=source,
                    schema=self.SCHEMA,
                    raw_path=root / "raw" / "metadata.txt",
                    reasoning_effort="medium",
                    prompt_cache_key="palomar-test-key",
                )

        self.assertEqual(result, self.RESULT)
        self.assertEqual(usage["usage_status"], "recorded")
        self.assertEqual(usage["broker"]["refusals"], {})
        self.assertEqual(len(upstream.requests), 2)
        for seen in upstream.requests:
            body = json.loads(seen["body"])
            self.assertEqual(seen["headers"]["x-openai-internal-codex-responses-lite"], "true")
            self.assertNotIn(UPSTREAM_CANARY, seen["body"].decode("ascii"))
            self.assertEqual(body["model"], PRODUCTION_MODEL)
            self.assertEqual(body["prompt_cache_key"], "palomar-test-key")
            self.assertNotIn("service_tier", body)
            self.assertNotIn("tools", body)
            self.assertEqual(body["text"]["verbosity"], "medium")
            self.assertEqual(body["text"]["format"]["schema"], self.SCHEMA)
            (additional,) = [item for item in body["input"] if item["type"] == "additional_tools"]
            self.assertTrue(broker.client_run_tool_list(additional["tools"]))
            namespaces = {tool["name"] for tool in additional["tools"]}
            self.assertIn("functions", namespaces)
            self.assertNotIn("collaboration", namespaces)
            self.assertNotIn("multi_agent_role", seen["body"].decode("ascii"))
        (output,) = [
            item
            for item in json.loads(upstream.requests[1]["body"])["input"]
            if item["type"] == "custom_tool_call_output"
        ]
        ran = json.dumps(output["output"])
        self.assertIn("a submitted repository", ran)
        self.assertIn("no-network", ran)

    def test_every_pass_of_a_review_sends_one_cache_key(self):
        """Pinned Codex keys each request by its own session; the broker replaces that."""
        self.require("sandbox", "codex")
        key = engine.prompt_cache_key(policy_commit="2" * 40, model=PRODUCTION_MODEL)
        with (
            FakeUpstream(self.responses({"turns": 0})) as upstream,
            tempfile.TemporaryDirectory() as directory,
        ):
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
            with mock.patch.dict(
                os.environ,
                {
                    broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                    broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
                },
            ):
                for step in ("metadata", "synthesis"):
                    engine.execute(
                        f"Return the {step} result as JSON.",
                        engine="codex",
                        command=None,
                        model=PRODUCTION_MODEL,
                        cwd=source,
                        schema=self.SCHEMA,
                        raw_path=root / "raw" / f"{step}.txt",
                        reasoning_effort="medium",
                        prompt_cache_key=key,
                    )

        self.assertGreaterEqual(len(upstream.requests), 3)
        # Two Codex processes, one session as the provider sees it.
        sessions = {seen["headers"]["session-id"] for seen in upstream.requests}
        self.assertEqual(sessions, {broker.derived_uuid("session", key)})
        for seen in upstream.requests:
            self.assertEqual(json.loads(seen["body"])["prompt_cache_key"], key)

    def test_passes_with_different_result_schemas_send_one_request_prefix(self):
        """The provider caches the output schema with the prompt, so passes send none."""
        self.require("sandbox", "codex")
        passes = {
            "metadata": (
                {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["title"],
                    "properties": {"title": {"type": "string"}},
                },
                {"title": "a theorem"},
            ),
            "synthesis": (
                {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["verdict", "reasons"],
                    "properties": {
                        "verdict": {"type": "string", "enum": ["pass", "fail"]},
                        "reasons": {"type": "array", "items": {"type": "string"}},
                    },
                },
                {"verdict": "pass", "reasons": []},
            ),
        }
        policy = "# Binding review policy\n\nShared by every pass.\n" * 50
        answer = {"turns": 0}

        def respond(handler):
            # One tool round trip per pass, so each pass sends two requests.
            answer["turns"] += 1
            if answer["turns"] % 2:
                item = {
                    "type": "custom_tool_call",
                    "name": "exec",
                    "input": "text('the tool ran')",
                    "call_id": "call_1",
                }
            else:
                message = {"type": "output_text", "text": json.dumps(answer["result"])}
                item = {"type": "message", "role": "assistant", "content": [message]}
            send_stream(
                handler,
                sse(
                    [
                        {"type": "response.created", "response": {"id": "resp"}},
                        {"type": "response.output_item.done", "item": item},
                        {"type": "response.completed", "response": {"id": "resp", "usage": USAGE}},
                    ]
                ),
            )

        with FakeUpstream(respond) as upstream, tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
            with mock.patch.dict(
                os.environ,
                {
                    broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                    broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
                },
            ):
                for step, (schema, result) in passes.items():
                    answer["result"] = result
                    returned, _usage = engine.execute(
                        f"{policy}\n# Binding policy prompt for this pass\n\nReview the {step}.",
                        engine="codex",
                        command=None,
                        model=PRODUCTION_MODEL,
                        cwd=source,
                        schema=schema,
                        raw_path=root / "raw" / f"{step}.txt",
                        reasoning_effort="medium",
                        prompt_cache_key="palomar-shared",
                        schema_in_prompt=True,
                        cache_breakpoints=(len(policy),),
                    )
                    self.assertEqual(returned, result)

        self.assertEqual(len(upstream.requests), 4)
        bodies = [seen["body"] for seen in upstream.requests]
        first, second = json.loads(bodies[0]), json.loads(bodies[2])
        self.assertNotIn("format", first["text"])
        self.assertNotIn("client_metadata", first)
        # As the provider receives them, the first requests of the two passes
        # are the same bytes up to where the pass's own task begins, and the
        # same after its prompt: nothing a Codex process invents for itself is
        # left in between.
        task = b"# Binding policy prompt for this pass"
        at = bodies[0].index(task)
        self.assertEqual(at, bodies[2].index(task))
        self.assertEqual(bodies[0][:at], bodies[2][:at])
        self.assertGreater(at, len(policy))
        self.assertEqual(
            {k: v for k, v in first.items() if k != "input"},
            {k: v for k, v in second.items() if k != "input"},
        )
        headers = [seen["headers"] for seen in upstream.requests]
        for name in ("session-id", "thread-id", "x-client-request-id", "x-codex-window-id"):
            self.assertEqual(len({header[name] for header in headers}), 1, name)
        self.assertFalse(any("x-codex-turn-metadata" in header for header in headers))
        # Within a pass the later request repeats the earlier one's items,
        # ids and all, so its own prefix is unchanged too.
        for earlier, later in ((0, 1), (2, 3)):
            items = json.loads(bodies[earlier])["input"]
            self.assertEqual(json.loads(bodies[later])["input"][: len(items)], items)
        # The provider saves a prefix only at a breakpoint: the shared policy
        # ends in one, so the second pass's first request can read it.
        shared = {
            "type": "input_text", "text": policy, "prompt_cache_breakpoint": {"mode": "explicit"}
        }
        for body in (first, second):
            self.assertEqual(body["input"][-1]["content"][0], shared)
            self.assertEqual(len(body["input"][-1]["content"]), 2)
        prompts = [
            "".join(block["text"] for block in body["input"][-1]["content"])
            for body in (first, second)
        ]
        self.assertEqual([body["input"][-1]["role"] for body in (first, second)], ["user"] * 2)
        self.assertTrue(all(prompt.startswith(policy) for prompt in prompts))
        for prompt, (schema, _) in zip(prompts, passes.values(), strict=True):
            self.assertIn(json.dumps(schema, indent=1), prompt)


if __name__ == "__main__":
    unittest.main()


def chatgpt_login(directory: Path, *, expires_in: float = 24 * 3600, **overrides: Any) -> Path:
    """A Codex ChatGPT login file holding canary tokens, as Codex writes one."""
    import base64

    def segment(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    token = ".".join(
        (segment({"alg": "none"}), segment({"exp": time.time() + expires_in}), CHATGPT_CANARY)
    )
    document = {
        "OPENAI_API_KEY": None,
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": token,
            "account_id": CHATGPT_ACCOUNT,
            "id_token": "id-token-canary",
            "refresh_token": CHATGPT_REFRESH_CANARY,
        },
        **overrides,
    }
    path = directory / "auth.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


CHATGPT_CANARY = "chatgpt-access-token-canary"
CHATGPT_REFRESH_CANARY = "chatgpt-refresh-token-canary"
CHATGPT_ACCOUNT = "account-id-canary"


class ChatGPTUpstreamTests(unittest.TestCase):
    """The operator-only local route through an operator's ChatGPT Codex login."""

    def test_it_is_off_unless_named_and_refused_anywhere_that_looks_like_ci(self):
        self.assertIsNone(broker.local_chatgpt_credential({}))
        with tempfile.TemporaryDirectory() as directory:
            path = chatgpt_login(Path(directory))
            found = broker.local_chatgpt_credential({broker.CHATGPT_AUTH_FILE_ENV: str(path)})
            self.assertEqual(found.account_id, CHATGPT_ACCOUNT)
            self.assertIn(CHATGPT_CANARY, found.access_token)
            self.assertNotIn(CHATGPT_CANARY, repr(found))
            for name in ("CI", "GITHUB_ACTIONS"):
                with self.subTest(name=name):
                    with self.assertRaises(broker.BrokerError):
                        broker.local_chatgpt_credential(
                            {broker.CHATGPT_AUTH_FILE_ENV: str(path), name: "true"}
                        )

    def test_only_a_chatgpt_login_with_time_left_is_used(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for label, path in (
                ("api key login", chatgpt_login(root, auth_mode="apikey")),
                ("expiring", chatgpt_login(root, expires_in=600)),
                ("expired", chatgpt_login(root, expires_in=-600)),
                ("no account", chatgpt_login(root, tokens={"access_token": "a.b.c"})),
                ("missing", root / "absent.json"),
            ):
                with self.subTest(case=label):
                    with self.assertRaises(broker.BrokerError) as caught:
                        broker.local_chatgpt_credential({broker.CHATGPT_AUTH_FILE_ENV: str(path)})
                    self.assertNotIn(CHATGPT_CANARY, str(caught.exception))
                    self.assertNotIn(CHATGPT_REFRESH_CANARY, str(caught.exception))

    def test_the_chatgpt_upstream_is_the_codex_backend_or_loopback_only(self):
        self.assertEqual(
            broker.upstream_origin("https://chatgpt.com", upstream="chatgpt"),
            (True, "chatgpt.com", 443),
        )
        self.assertEqual(
            broker.configured_upstream_origin({}, upstream="chatgpt"), broker.CHATGPT_UPSTREAM_ORIGIN
        )
        with self.assertRaises(broker.BrokerError):
            broker.upstream_origin("https://api.openai.com", upstream="chatgpt")
        # And the production upstream never goes to ChatGPT.
        with self.assertRaises(broker.BrokerError):
            broker.upstream_origin("https://chatgpt.com")
        with self.assertRaises(broker.BrokerError):
            broker.BrokerPolicy(model=MODEL, upstream="elsewhere")

    def test_the_token_and_account_are_injected_on_the_way_out(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(
                model=MODEL, upstream="chatgpt", upstream_origin=upstream.origin
            )
            server, ledger = broker.build_server(
                policy=policy,
                capability=CAPABILITY,
                upstream_key=CHATGPT_CANARY,
                upstream_account_id=CHATGPT_ACCOUNT,
            )
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                status, headers, _body = request(
                    f"http://127.0.0.1:{server.server_address[1]}",
                    headers={broker.CHATGPT_ACCOUNT_HEADER: "smuggled-account"},
                )
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=10)
        self.assertEqual(status, 200)
        forwarded = upstream.requests[0]
        self.assertEqual(forwarded["path"], broker.CHATGPT_RESPONSES_PATH)
        self.assertEqual(forwarded["headers"]["authorization"], f"Bearer {CHATGPT_CANARY}")
        self.assertEqual(forwarded["headers"][broker.CHATGPT_ACCOUNT_HEADER], CHATGPT_ACCOUNT)
        self.assertNotIn(CHATGPT_CANARY, json.dumps(headers))
        self.assertEqual(ledger.summary()["upstream"], "chatgpt-codex-backend")

    def test_the_api_upstream_is_unchanged(self):
        with FakeUpstream() as upstream:
            policy = broker.BrokerPolicy(model=MODEL, upstream_origin=upstream.origin)
            with running_broker(policy) as (base, ledger, _server):
                request(base, headers={broker.CHATGPT_ACCOUNT_HEADER: "smuggled-account"})
        forwarded = upstream.requests[0]
        self.assertEqual(forwarded["path"], broker.RESPONSES_PATH)
        self.assertNotIn(broker.CHATGPT_ACCOUNT_HEADER, forwarded["headers"])
        self.assertNotIn("upstream", ledger.summary())

    def test_a_chatgpt_broker_needs_the_account(self):
        policy = broker.BrokerPolicy(
            model=MODEL, upstream="chatgpt", upstream_origin="http://127.0.0.1:9"
        )
        with self.assertRaises(broker.BrokerError):
            broker.build_server(policy=policy, capability=CAPABILITY, upstream_key=CHATGPT_CANARY)

    def test_the_engine_refuses_both_credentials_at_once(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            engine, "require_pinned_codex"
        ), mock.patch.dict(
            os.environ,
            {
                broker.UPSTREAM_KEY_ENV: UPSTREAM_CANARY,
                broker.CHATGPT_AUTH_FILE_ENV: str(chatgpt_login(Path(directory))),
            },
        ):
            os.environ.pop("CI", None)
            os.environ.pop("GITHUB_ACTIONS", None)
            with self.assertRaisesRegex(engine.EngineError, "not both"):
                engine._run_brokered_codex(
                    "prompt",
                    model=MODEL,
                    reasoning_effort=None,
                    cwd=Path(directory),
                    engine_output=Path(directory) / "out",
                    schema_name="schema.json",
                    output_name="message.txt",
                )


class ChatGPTCodexIntegrationTests(UsesCapabilities, unittest.TestCase):
    """Pinned Codex in the real namespace, through a ChatGPT-mode broker."""

    def test_a_whole_codex_pass_reaches_the_chatgpt_route_with_the_login_outside(self):
        self.require("sandbox", "codex")
        state = {"turns": 0}
        integration = CodexIntegrationTests()
        with (
            FakeUpstream(integration.responses(state)) as upstream,
            tempfile.TemporaryDirectory() as directory,
        ):
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "README.md").write_text("a submitted repository\n", encoding="utf-8")
            subprocess.run(["git", "init", "--quiet"], cwd=source, check=True)
            login = chatgpt_login(root)
            environment = {
                broker.CHATGPT_AUTH_FILE_ENV: str(login),
                broker.UPSTREAM_ORIGIN_ENV: upstream.origin,
            }
            with mock.patch.dict(os.environ, environment):
                for name in ("CI", "GITHUB_ACTIONS", broker.UPSTREAM_KEY_ENV, "OPENAI_API_KEY"):
                    os.environ.pop(name, None)
                result, usage = engine.execute(
                    "Return the review result as JSON.",
                    engine="codex",
                    command=None,
                    model=MODEL,
                    cwd=source,
                    schema=CodexIntegrationTests.SCHEMA,
                    raw_path=root / "raw" / "metadata.txt",
                    reasoning_effort="high",
                )
            events = (root / "raw" / "metadata.events.jsonl").read_text(encoding="utf-8")
        self.assertEqual(result, CodexIntegrationTests.RESULT)
        self.assertEqual(usage["broker"]["upstream"], "chatgpt-codex-backend")
        for seen in upstream.requests:
            self.assertEqual(seen["path"], broker.CHATGPT_RESPONSES_PATH)
            self.assertIn(CHATGPT_CANARY, seen["headers"]["authorization"])
            self.assertEqual(seen["headers"][broker.CHATGPT_ACCOUNT_HEADER], CHATGPT_ACCOUNT)
            self.assertNotIn(CHATGPT_REFRESH_CANARY, json.dumps(seen["headers"]))
            self.assertNotIn(CHATGPT_REFRESH_CANARY.encode(), seen["body"])
        self.assertNotIn(CHATGPT_CANARY, events)
