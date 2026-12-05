"""Completed review passes kept across a failed attempt, and when to reuse them.

A review is a sequence of paid model passes. When a later pass, synthesis or
delivery fails, the next attempt runs on a fresh runner, so the completed passes
would otherwise be paid for again. Reviewer keeps them in the private State
record as `submissions/<id>/review-checkpoint.json` and reuses one only when the
next attempt would send the engine exactly the same request: the same policy
commit, engine identity and reasoning effort, the same source and mechanical
evidence, and a byte-identical prompt and result schema for that pass. Earlier
pass results are part of a later pass's prompt, so a pass that is re-run with a
different result invalidates every later pass that reads it.

This module is pure: it neither reads nor writes State.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

SCHEMA_VERSION = 1
FILENAME = "review-checkpoint.json"
# The contents API stops returning file content inline at one megabyte.
MAX_BYTES = 800_000


def text_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def json_digest(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return text_digest(encoded)


def binding(
    *,
    policy_commit: str,
    engine_identity: str,
    reasoning_effort: str | None,
    mechanical: dict[str, Any],
) -> dict[str, Any]:
    source = mechanical.get("source") or {}
    return {
        "policy_commit": policy_commit,
        "engine_identity": engine_identity,
        "reasoning_effort": reasoning_effort,
        "source_repository": source.get("repository"),
        "source_commit": source.get("commit"),
        "mechanical_sha256": json_digest(mechanical),
    }


def entry(
    step: str,
    *,
    prompt: str,
    schema: Any,
    result: dict[str, Any],
    usage: dict[str, Any],
) -> dict[str, Any]:
    return {
        "step": step,
        "prompt_sha256": text_digest(prompt),
        "schema_sha256": json_digest(schema),
        "result": copy.deepcopy(result),
        "usage": copy.deepcopy(usage),
    }


def document(
    submission_id: str,
    *,
    bound: dict[str, Any],
    passes: list[dict[str, Any]],
    saved_at: str,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "submission_id": submission_id,
        "saved_at": saved_at,
        "binding": copy.deepcopy(bound),
        "passes": copy.deepcopy(passes),
    }


def encoded_size(value: dict[str, Any]) -> int:
    return len((json.dumps(value, indent=2) + "\n").encode("utf-8"))


def usable_passes(
    checkpoint: Any, *, submission_id: str, bound: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """The checkpoint's passes by step, or nothing if it does not bind this attempt."""
    if (
        not isinstance(checkpoint, dict)
        or checkpoint.get("schema_version") != SCHEMA_VERSION
        or checkpoint.get("submission_id") != submission_id
        or checkpoint.get("binding") != bound
        or not isinstance(checkpoint.get("passes"), list)
    ):
        return {}
    usable: dict[str, dict[str, Any]] = {}
    for item in checkpoint["passes"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"step", "prompt_sha256", "schema_sha256", "result", "usage"}
            or not isinstance(item["step"], str)
            or item["step"] == "synthesis"
            or item["step"] in usable
            or not isinstance(item["result"], dict)
            or item["result"].get("step") != item["step"]
            or not isinstance(item["usage"], dict)
        ):
            return {}
        usable[item["step"]] = item
    return usable


def reusable(
    usable: dict[str, dict[str, Any]], step: str, *, prompt: str, schema: Any
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """A copy of the saved result and usage when this exact request was answered."""
    item = usable.get(step)
    if (
        item is None
        or item["prompt_sha256"] != text_digest(prompt)
        or item["schema_sha256"] != json_digest(schema)
    ):
        return None
    return copy.deepcopy(item["result"]), copy.deepcopy(item["usage"])
