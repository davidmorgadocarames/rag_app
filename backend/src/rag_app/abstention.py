"""The abstention contract (T15.19.3, block abstain-contract, gap G-b, DEC-092/118).

Five reason codes, one meaning each, used wherever the RAG pipeline (``rag_app.generation``)
decides to abstain instead of answering:

- ``no_chunks`` -- retrieval returned zero chunks (nothing to even try to answer from).
- ``below_threshold`` -- chunks were retrieved, but the model itself judged them insufficient
  to answer the question (the ``INSUFFICIENT_CONTEXT`` sentinel, ``generation.parse_answer``).
- ``contradictory_evidence`` -- the answer cited real chunks, but the independent groundedness
  judge (``generation.check_groundedness``) found the claim is NOT actually supported by them.
- ``unsupported_claim`` -- the model made a claim with no valid citation at all (the T15.21.1
  sufficiency control, DEC-118), or produced no real claim (citation markers only / empty body,
  the F70 retry guard) -- both are "a claim nothing backs", the same reason in different shapes.
- ``loop_limit`` -- an iterative task (the Phase 17/20 writer-reviewer loop, DEC-092 C1) gave
  up after its max rounds with no accepted result. **Self-reported boundary:** no code in this
  repo produces this reason yet -- the loop itself does not exist until T17.1.2 (agent loop) /
  T20.2.1 (``code_fix`` task). Defined and validated here at the CONTRACT level only (the code
  is a valid member of :data:`ABSTENTION_REASONS` and round-trips through
  :func:`check_abstention_contract`) so those later blocks have a ready-made, already-tested
  value to attach instead of inventing one (X13: dormant, no live producer, never a security
  control so this is safe to ship dormant).

Not every ``abstained=True`` answer carries one of these five codes: a pre-retrieval SECURITY
refusal (the jailbreak classifier, a canary-leak block, the output-guard's own backstop) is a
different kind of thing -- an "I will not" rather than an "I don't know" -- and keeps its own
existing metrics (``metrics.observe_jailbreak_blocked``/``observe_canary_leak``) instead of a
reason code from this contract. See ``docs/ABSTENTION_CONTRACT.md`` for the full picture.
"""

from __future__ import annotations

from typing import Literal

AbstentionReason = Literal[
    "no_chunks",
    "below_threshold",
    "contradictory_evidence",
    "unsupported_claim",
    "loop_limit",
]

ABSTENTION_REASONS: frozenset[str] = frozenset(
    {"no_chunks", "below_threshold", "contradictory_evidence", "unsupported_claim", "loop_limit"}
)


def is_valid_abstention_reason(reason: str | None) -> bool:
    """Whether ``reason`` is one of the five codes above (``None`` is never valid here --
    use :func:`check_abstention_contract` for the "no code at all" case, which depends on
    whether the answer actually abstained)."""
    return reason is not None and reason in ABSTENTION_REASONS


def check_abstention_contract(abstained: bool, reason: str | None) -> bool:
    """The deterministic invariant this whole contract rests on: an abstention always carries
    exactly one of the five codes above, and a non-abstained answer never carries one at all.
    ``True`` means the pair is contract-compliant; ``False`` is a violation -- e.g. an
    abstention with ``reason=None`` ("an abstention without a code"), which
    ``rag_app.eval.deterministic.check_abstention_reason`` turns into a failing exam check."""
    if not abstained:
        return reason is None
    return is_valid_abstention_reason(reason)
