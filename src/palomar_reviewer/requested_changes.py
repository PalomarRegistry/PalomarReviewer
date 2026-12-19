"""Keep a review's requested changes to the items its failed checks block on.

Policy makes only an error finding, which only a failed check carries, a
blocking item. A warning finding, including every finding of a check
`without_non_blocking_failure` downgraded, is disclosed in `warnings` and is
not something the submitter has to fix. Synthesis writes `requested_changes`
as free text, regrouped and reworded from the findings, so the two lists share
no identifier. The model nonetheless often turns a warning finding into a
requested change, which tells the submitter a non-blocking remark is mandatory.

So each requested change is tied back to the findings by the distinctive
words it shares with them, and one that a warning finding backs and no error
finding does is dropped. The finding itself stays in `warnings`, which
synthesis must copy every finding message into. Matching by words is
approximate, so the rule leans towards keeping:

- A requested change is error-backed when it, or any one of its sentences,
  shares at least `MINIMUM_SHARE` of its distinctive words with some error
  finding and at least as large a share as with any warning finding. A request
  that groups an error with a warning is therefore kept whole; requests are
  never rewritten.
- A requested change is dropped only when it is not error-backed and it shares
  at least `MINIMUM_SHARE` of its words with some warning finding. A request
  that resembles no finding at all is kept, because a terse paraphrase of an
  error finding (a formula and a file name, say) can share almost no words
  with it.
- Every error finding keeps the requested change that shares the most words
  with it, even when that request looked like a warning's. Dropping a request
  therefore never leaves an error finding without the request that addresses
  it best.

Without any error finding no check failed and nothing is blocking, so every
requested change is dropped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

MINIMUM_SHARE = 0.2
MINIMUM_SENTENCE_WORDS = 3

# Words every finding and every request use, which say nothing about which
# finding a request comes from.
_COMMON_WORDS = frozenset(
    """
    the and for that with this from are its which into not has have does but any
    each all one their them they than then there these those also only such when
    where what whose while about after before both can may must should would will
    been being was were more most other same some very upon under over between
    through without within state states stated says say readme abstract
    description project revise make add remove give use uses using lean proof
    proves proved theorem theorems lemma result results statement statements
    selected challenge solution account public entry registry readers reader file
    files section paragraph text
    """.split()
)
_WORD = re.compile(r"[^\W_]+(?:[_'.][^\W_]+)*")
_SENTENCE_END = re.compile(r"(?<=[.;!?])\s+")


def distinctive_words(text: str) -> frozenset[str]:
    """The words of `text` that can tell one finding from another."""
    return frozenset(
        word
        for word in _WORD.findall(text.casefold())
        if not (len(word) < 3 and word.isascii()) and word not in _COMMON_WORDS
    )


def _share(words: frozenset[str], finding: frozenset[str]) -> float:
    return len(words & finding) / len(words) if words else 0.0


def _best_share(words: frozenset[str], findings: Iterable[frozenset[str]]) -> float:
    return max((_share(words, finding) for finding in findings), default=0.0)


def _error_backed(
    request: str, errors: Sequence[frozenset[str]], warnings: Sequence[frozenset[str]]
) -> bool:
    whole = distinctive_words(request)
    parts = [whole] + [
        words
        for words in map(distinctive_words, _SENTENCE_END.split(request))
        if len(words) >= MINIMUM_SENTENCE_WORDS
    ]
    for words in parts:
        error = _best_share(words, errors)
        if error >= MINIMUM_SHARE and error >= _best_share(words, warnings):
            return True
    return False


def error_backed_requests(
    requested_changes: Sequence[str], findings: Sequence[Mapping[str, Any]]
) -> list[str]:
    """The requested changes, in order, less those only a warning finding backs.

    `findings` are every check's findings, each with `severity` and `message`.
    See the module docstring for the rule and why it leans towards keeping.
    """
    errors = [
        distinctive_words(item["message"]) for item in findings if item["severity"] == "error"
    ]
    warnings = [
        distinctive_words(item["message"]) for item in findings if item["severity"] != "error"
    ]
    if not errors:
        return []
    words = [distinctive_words(request) for request in requested_changes]
    keep = [
        _error_backed(request, errors, warnings)
        or _best_share(request_words, warnings) < MINIMUM_SHARE
        for request, request_words in zip(requested_changes, words, strict=True)
    ]
    for error in errors:
        candidates = [
            (len(error & request), index)
            for index, request in enumerate(words)
            if _share(request, error) >= MINIMUM_SHARE
        ]
        if candidates:
            # The earliest request wins a tie, so the result does not depend on
            # anything but the two lists.
            _shared, index = max(candidates, key=lambda item: (item[0], -item[1]))
            keep[index] = True
    return [request for request, kept in zip(requested_changes, keep, strict=True) if kept]
