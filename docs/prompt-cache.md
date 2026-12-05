# Prompt cache across review passes: findings so far

Recorded December 2026. Production stayed on the OpenAI API route throughout,
but its credit balance was empty, so every real-provider measurement below was
made through the operator-only ChatGPT Codex route (`chatgpt.com` backend) from
https://github.com/PalomarRegistry/PalomarReviewer/pull/188. Nothing here has
yet been measured on the API endpoint production uses.

## Baseline

Spend records of 2,491 `gpt-6-sol` reviews under Codex 0.147 (mean $1.248,
median $1.186): cache writes were about 72% of the cost, cache reads 18% and
output 9%. Within a pass, later requests read 74-87% of their input from the
cache. The first request of every pass was written in full, including
classification and synthesis, which mostly make a single request. If every pass
after the first read the shared framing, policy and evidence from the cache,
the estimate is about $0.53 saved per review (44%).

## What changed

- https://github.com/PalomarRegistry/PalomarReviewer/pull/189 (perf: share the
  provider prompt cache across review passes): one `prompt_cache_key` per
  policy, model and Codex release, and prompts ordered so that passes share
  the longest prefix.
- https://github.com/PalomarRegistry/PalomarReviewer/pull/192 sent one union
  output schema from every pass. It failed on the real backend: strict decoding
  emits properties in schema order, so a metadata pass was steered into the
  synthesis variant. Replaced by
  https://github.com/PalomarRegistry/PalomarReviewer/pull/193 (fix: state each
  pass's schema in its prompt instead of a shared union): Codex passes send no
  structured-output schema and state their own at the end of the prompt.
  26/26 passes validated on the real backend.
- https://github.com/PalomarRegistry/PalomarReviewer/pull/194 (perf: give every
  pass under one cache key the same session and item ids): the broker replaces
  Codex's per-process item ids, session headers and analytics metadata, so two
  passes' first requests are byte-identical up to the pass's task text (first
  difference at byte 41,424 instead of byte 89, measured with the fake
  upstream in `tests/test_broker.py`).

## Measured on the ChatGPT backend

- Changing only the output schema, even one description string, drops a
  repeated request's cache hit to 0. The schema is read ahead of the prompt.
- Within a pass, requests that replay `x-codex-turn-state` read 77-89% from the
  cache.
- The first request of a pass reads only about 7k tokens, the Codex preamble,
  from an earlier pass. This held with per-pass schemas, with no schema (#193),
  with stable session and item ids (#194), and with a per-review cache key and
  a single worker. So it is not cache-key overflow, and nothing the reviewer
  controls in the request changed it.
- Hand-built requests through the broker (not Codex) once read 38.6k of 38.9k
  tokens across requests with a shared prefix, but an identical repeated pair
  then read 0. Hits on this backend look routing-dependent.
- Four full reviews each on #193 and #194 cost $0.58-1.23 (mean $0.86), with
  no clear change from 98ed360 (median about $0.80).

Cross-pass caching work is parked here. Replaying `x-codex-turn-state` across
passes was considered and rejected.

## What to measure first when API credits return

1. Run a review on the promoted Reviewer and read the first request of each
   pass after classification from `spend.json`: `cached_input_tokens` against
   `input_tokens`. If it is well above the ~12k Codex 0.173 preamble, the API
   honours the shared prefix that the ChatGPT backend does not, and the $0.53
   estimate above is the one to check against.
2. Repeat one pass's first request twice in a row with the same cache key, to
   separate "the API does not cache across sessions" from "this pass's prefix
   differs".
3. Compare the per-review mean spend against the baseline over at least ten
   reviews before drawing a conclusion, since single reviews vary by a factor
   of two.
