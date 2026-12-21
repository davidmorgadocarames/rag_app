# Abstention contract (T15.19.3, block `abstain-contract`, gap G-b, DEC-092/118)

Source: the 2026-12-05 planning review §2.2
gap G-b; DEC-118 (guardrail-confirm item 2, 2026-12-13) — "the assistant must say it does not
know, never assume or invent", enforced by external guardrails (code outside the generator),
not a prompt-only rule.

## What this is

`rag_app.abstention` defines **five reason codes**. Every place `rag_app.generation` decides
to abstain for an epistemic reason (not enough/contradictory evidence, not "I refuse") attaches
exactly one of them to the returned `Answer.abstention_reason`:

| Code | Meaning | Real producer today |
|---|---|---|
| `no_chunks` | Retrieval returned zero chunks — nothing to even try to answer from. | `generation.answer_from_chunks` / `.answer_question_stream`, the `if not chunks:` branch. |
| `below_threshold` | Chunks were retrieved, but either the model itself judged them insufficient (`INSUFFICIENT_CONTEXT` sentinel), OR (T-answerability-check, DEC-151 block 2) the independent verifier judged the CONTEXT does not actually answer the QUESTION at all — a real chunk can be genuinely on-topic and still never address the specific procedure asked for (nginx/AWS IAM/malware/Cisco: see below). | `generation.parse_answer` (the model's own sentinel) and `generation.check_groundedness` / `._check_groundedness_counted`'s new `sufficiency == "insufficient"` branch (takes priority over "not grounded" — see next row). |
| `contradictory_evidence` | The answer cited real chunks, but the independent groundedness judge found the claim is NOT actually supported by them (the context DOES answer the question; the claim just misreads/contradicts it). | `generation.check_groundedness` / `._check_groundedness_counted`, the "not grounded AND sufficiency != insufficient" branch. |
| `unsupported_claim` | A claim with no valid citation at all (T15.21.1 sufficiency control, DEC-118), or no real claim at all (citation-markers-only/empty body, the F70 retry guard) — both are "a claim nothing backs". | The "no citations" branch and the "still citation-only/empty after retry" branch, both in `answer_from_chunks`/`answer_question_stream`. |
| `loop_limit` | An iterative task (the Phase 17/20 writer-reviewer loop, DEC-092 C1) exhausted its max rounds with no accepted result. | **None yet — see "Self-reported boundary" below.** |

The reason travels in the answer payload, backwards compatible: the persisted message JSON,
the `GET /conversations/{id}` `MessageOut.abstention_reason` field, and the `/chat/stream`
`"done"` SSE event all carry it as a new, optional field (`None` for every message stored
before this block, and for every reply shape this contract does not cover — see below). An
older client that does not read the field is unaffected.

## What this is NOT

Not every `Answer.abstained == True` carries one of the five codes above. A **pre-retrieval
security refusal** — the jailbreak classifier (`generation._jailbreak_guard`), a canary-leak
block (the raw-reply check in `answer_from_chunks`/the stream loop, and the independent
re-check inside `assistant.output_guard.guard_reply`), or the output-guard's own
citation-validity backstop — is a different kind of thing: an "I will not" rather than an "I
don't know". These keep their own, pre-existing dedicated metrics
(`metrics.observe_jailbreak_blocked`, `metrics.observe_canary_leak`) and stay
`abstention_reason=None`. Folding them into one of the five codes would misclassify a security
block as an epistemic gap in the exam's own per-reason measurements — worse than leaving it
uncoded.

## The deterministic invariant

`rag_app.abstention.check_abstention_contract(abstained, reason)`:

- a **non-abstained** answer must carry **no** reason (`reason is None`);
- an **abstained** answer must carry **one of the five valid codes** — `reason is None` is
  always a violation here. This is the row's own Done-when: *"an abstention without a code
  fails a deterministic check."*

`rag_app.eval.deterministic.check_abstention_reason` applies this at the exam level: an
item/turn whose own fixture names an `expected_abstention_reason` must get EXACTLY that code —
wrong code, no code, or no abstention at all are all failures. An item/turn that names no
expectation (every pre-existing fixture row) is a no-op, same convention as
`required_facts`/`check_required_facts`. `rag_app.eval.gate._abstention_reason_failures` /
`._abstention_reason_failures_v2` wire this into the real gate's `eval` step (v1/v2
respectively), reported like every other gate failure (never quarantinable — it is rule-based,
not an LLM judge).

## Exam items, one real producer per code

- **`no_chunks`** — `eval/golden_set.jsonl`'s `neg-no-chunks`: an otherwise-answerable question
  (`"How do I prevent SQL injection?"`) filtered to a `version` string that matches no document
  in the corpus — `retrieve()`/`hybrid_search` return `[]` by construction (a plain SQL `WHERE
  version = :version` with no match), independent of the model entirely. This is the ONLY code
  that can be forced purely at the retrieval layer, with no dependence on what the model says.
- **`below_threshold`** — the five pre-existing out-of-corpus items/dialogues
  (`eval/golden_set.jsonl`'s `neg-cisco`/`neg-capital`/`neg-nginx`/`neg-iam`,
  `eval/golden_set_v2.jsonl`'s `abstain-en-cisco`/`abstain-en-aws-iam`/`abstain-en-k8s`/
  `abstain-es-nginx`/`abstain-es-malware`) now carry `expected_abstention_reason:
  "below_threshold"` — verified against a real `--only eval` run's own per-item artefacts
  before being committed as final (same discipline `exam-v2-facts`'s ADR section used for
  `required_facts`), not merely reasoned about: chunks ARE retrieved for these (the corpus
  always returns its top-k regardless of relevance), and the system prompt instructs the model
  to reply with the literal `INSUFFICIENT_CONTEXT` sentinel when the context does not answer —
  confirmed this is what actually happens, not a guess.
- **`unsupported_claim`** / **`contradictory_evidence`** — fix round 3 (DEC-144, 2026-12-15):
  the user did not accept a contract-level substitute for these two codes (see "Fix round 3"
  below) — each now has a REAL `eval/golden_set.jsonl` item (`neg-unsupported-claim`,
  `neg-contradictory-evidence`) that goes through the exam's REAL `evaluate()` path end to
  end: real retrieval (`retrieve()`/`hybrid_search` against the real corpus, same as every
  other item), the real `generation.answer_from_chunks` abstention/guard logic, the real
  reason-code attachment, and the real exam scoring
  (`rag_app.eval.deterministic.check_abstention_reason` / `rag_app.eval.gate.
  _abstention_reason_failures`). The ONLY thing replaced is the model's own wording, via a
  PREPARED, fault-injected reply the item declares for itself (`GoldenItem.prepared_reply`,
  `rag_app.eval.runner.PreparedReply`) — see "Fix round 3" below for the injection seam, why
  it cannot leak to production, and the one-shot semantics. The pre-existing contract-level
  tests (`backend/tests/test_abstention_contract.py`, both the plain and stream path, a
  scripted fake chat client) still exist unchanged — they cover the SAME codes at the unit
  level, with zero DB/retrieval, as a cheap/fast complement to the real exam items.

## Sufficiency check (T-answerability-check, DEC-151 block 2)

The cascade review (status/proposals, 2026-12-18, corpus v2 eval) found that `below_threshold`
depended ONLY on the model's own willingness to say `INSUFFICIENT_CONTEXT` — there was no
check anywhere for "does the retrieved CONTEXT actually answer THIS question", as opposed to
"is every claim in the answer backed by some chunk". With a large corpus (v2, 172 documents)
almost any question finds SOME real, on-topic chunk, so the model answered with genuinely
real citations that never actually explained the specific procedure asked for (nginx reverse
proxy setup, AWS IAM key rotation, Linux malware detection, Cisco switch hardening — all
"neighbour" topics the corpus mentions in passing but does not cover).

`generation.check_groundedness` / `._check_groundedness_counted` now ask the SAME verifier LLM
call (0 extra calls, cascade option C) a second, independent question in the SAME reply:
`GroundednessVerdict.sufficiency` is one of `"sufficient"` / `"partial"` / `"insufficient"`.
Mapping, in priority order:

1. `sufficiency == "insufficient"` → full abstention, `below_threshold` — regardless of
   `grounded` (the nginx/AWS IAM/malware/Cisco fix; also DEC-151 point 3: the malware item's
   old `contradictory_evidence` mismatch was the SAME root cause, not a separate bug).
2. `not grounded` (and sufficiency is not `"insufficient"`) → `contradictory_evidence`,
   unchanged from before this block.
3. `sufficiency == "partial"` → **not** an abstention. The answer is returned as-is (the
   covered part, unchanged) with a clearly stated gap appended
   (`assistant.replies.partial_coverage_note`, e.g. "Not covered by the corpus: <X>.") — DEC-094's
   "answer the covered part, state clearly what is not covered", extended from compound
   questions to a single question the corpus only partly covers.
4. `sufficiency == "sufficient"` and grounded → the normal, unchanged answer.

**Self-reported boundary:** the verdict is still a small, bounded LLM call (qwen2.5:7b locally)
— it is not infallible. **Fix round 1** (idle `gate.sh --full` regression, 2026-12-19): the live
model frequently skips the literal `UNCOVERED:` keyword and continues straight after `PARTIAL`
instead (e.g. `"GROUNDED PARTIAL: Missing specific examples..."`) — `_parse_groundedness_verdict`
now also accepts that shape (`_extract_partial_fallback_phrase`, tried only when the strict
`UNCOVERED:` line is absent), so a genuine PARTIAL verdict with a real gap statement is no
longer silently downgraded to a full abstention just because the model phrased the gap
differently. Only a truly empty reply after `PARTIAL` (nothing at all) still downgrades to
`"insufficient"` — see `generation._parse_groundedness_verdict`'s own docstring. The streaming
path shows raw preview tokens to the user BEFORE this check runs (the SAME pre-existing
architectural boundary the groundedness check already had — see
`docs/adr/adr_phase14_assistant.md`), not a new gap this block introduces.

## "What is left to explain?" follow-up (user amendment Q5)

A user who received a PARTIAL answer can ask a follow-up naming the gap ("what is left to
explain?" / "¿qué falta por explicar?", a small fixed set of phrasings,
`assistant.replies.match_coverage_followup_language`). This is resolved deterministically —
never retrieval, never an LLM call, never the router's classification — by reusing the
EXISTING conversation-memory mechanism: `last_turn` (`assistant.memory.format_last_turn`,
already read by every conversational entry point since block `14-C1`) literally contains the
previous answer's own `partial_coverage_note` line; `assistant.replies.extract_uncovered_note`
reads it back out, and `generation._coverage_followup_answer` returns the fixed "here is what
my previous answer did not cover: X" reply. `None` (falls through to the normal pipeline)
whenever there is no `last_turn`, the phrasing does not match, or the previous turn was not a
partial-coverage answer. Wired only into `generation.answer_question_stream` (the one entry
point with real conversation memory — `answer_question`/`POST /chat` is deliberately stateless,
see `assistant.memory`'s own module docstring).

### How the gate measures the follow-up (block `coverage-followup-eval`)

The SAME deterministic check above is also wired into `rag_app.eval.runner.evaluate_dialogues`
— a FOURTH entry point, checked at the same place (before `understand()`/retrieval) — so the
"what is left to explain?" / "¿qué falta por explicar?" mechanism is exercised by the gate's
own golden-set v2 run (`gate.sh --only eval` / `--full`) on every run, not only by the
production-code-path integration tests in `test_generation_sufficiency.py`. A new intent,
`"coverage_followup"`, was added to `eval/dataset.py`'s `ALLOWED_INTENTS` for a turn that
expects the short-circuit to fire; `Turn` gained the same `prepared_reply` field `GoldenItem`
already had (DEC-144) — the live model's own wording for the sufficiency axis is not reliably
reproducible run to run (confirmed live: the identical question, temperature 0, alternated
between a partial-coverage note and a plain answer across repeated calls), so the real
golden-set items in `eval/golden_set_v2.jsonl` (`coverage-followup-oscmd`,
`es-coverage-followup-oscmd`) script the first turn's own model reply to force a genuine
`sufficiency="partial"` verdict deterministically, while retrieval and every downstream guard/
abstention rule still run for real. The follow-up turn itself is NEVER scripted — it is the
real `_coverage_followup_answer` short-circuit, proven byte-identical across repeated runs
against the real dev DB/model. `coverage-followup-negative` is the negative case: a fully
sufficient first turn, so the SAME follow-up phrasing correctly falls through to the real
router (`observed_intent="followup"`, never `"coverage_followup"`) — proving the short-circuit
is keyed on `last_turn`'s own content, not on phrasing alone.

## Self-reported boundary: `loop_limit` is dormant

No code in this repo produces `loop_limit` yet — the iterative writer-reviewer loop itself
(T17.1.2 agent loop; T20.2.1 `code_fix` task, DEC-092 C1: "max 4 rounds, stop on identical draft
hash, exhausted → best candidate marked 'draft not approved' + reviewer's reason, never
applied") does not exist until those later blocks land. `loop_limit` is defined and validated
ONLY at the contract level here: it is a member of `rag_app.abstention.ABSTENTION_REASONS` and
round-trips through `check_abstention_contract` (see
`test_loop_limit_has_no_production_producer_yet_but_validates_at_contract_level`), so those
later blocks have a ready-made, already-tested value to attach instead of inventing a sixth
code. This is X13 dormant-code territory in spirit (an unfinished feature's reason code exists
before its producer), but it is not a security control and nothing is mounted/routed — there is
simply no live call site yet, which this document states plainly rather than leaving an
undocumented gap.
