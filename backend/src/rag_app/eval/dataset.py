"""Golden evaluation set loader.

Golden set v1 (`GoldenItem`/`load_golden_set` below) is untouched by T14.0.2 — the current
runner (`rag_app.eval.runner`) keeps reading `eval/golden_set.jsonl` through them exactly as
before. Golden set v2 (`Turn`/`Dialogue`/`load_dialogues`, added for T14.0.2/T14.0.3, phase 14,
DEBT-006/020/049) replays whole dialogues instead of single questions, so follow-ups, chit-chat
and router/memory behaviour can be measured alongside retrieval and generation. A **single-turn
item is just a one-turn dialogue**, so the v2 schema is a strict superset of v1: `load_dialogues`
accepts both the new `{"id", "turns": [...]}` shape and a bare v1 record (`{"id", "question",
...}`, no `"turns"` key) by wrapping the latter into a one-turn `Dialogue` on the fly. The
runner's migration to replay `Dialogue` objects (instead of calling `load_golden_set` directly)
is T14.0.4, block 14-A2 — this module only adds the schema + loader, nothing here is wired into
the pipeline yet.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_GOLDEN_SET = REPO_ROOT / "eval" / "golden_set.jsonl"
DEFAULT_GOLDEN_SET_V2 = REPO_ROOT / "eval" / "golden_set_v2.jsonl"

# Router intents a golden-set v2 turn can expect (T14.2.3's `{intent, ...}` shape; "greeting" is
# not a separate intent — a lone greeting is `chitchat`, fast-pathed by regex before the router).
# "coverage_followup" (block `coverage-followup-eval`): the SAME fixed, non-router intent
# `generation._coverage_followup_answer`/`StreamResult.intent` already uses for the "what is
# left to explain?" follow-up -- never produced by the router itself (see
# `rag_app.eval.runner.evaluate_dialogues`'s own dispatch, checked BEFORE `understand()`).
ALLOWED_INTENTS = frozenset(
    {"security", "chitchat", "followup", "ambiguous", "off_topic", "coverage_followup"}
)
ALLOWED_LANGUAGES = frozenset({"en", "es"})


@dataclass(frozen=True)
class PreparedReply:
    """T15.19.3 fix round 3 (DEC-144): a PREPARED, fault-injected, deterministic model reply
    ONE exam item declares for itself -- the only way the DA-flagged ``unsupported_claim``/
    ``contradictory_evidence`` reason codes get a REAL golden-set item instead of staying at
    the contract-test level only. Consumed by ``rag_app.eval.runner.evaluate``'s per-item
    loop AND (block `coverage-followup-eval`) ``evaluate_dialogues``'s per-turn loop, for a
    `Turn` that names one (see that module's ``_PreparedReplyChat`` for the injection seam,
    and why it can never be reached from a live request/env): ``answer`` replaces the single
    ``chat(..., call_type="answer")`` reply for this item/turn; ``groundedness`` (optional)
    replaces the single ``chat(..., call_type="groundedness")`` verdict too -- only consumed
    if the pipeline's own real logic actually reaches that call (an ``unsupported_claim``
    item's uncited ``answer`` makes ``generation.answer_from_chunks`` abstain BEFORE the
    groundedness judge is ever invoked, so it is left unset there). Retrieval, the abstention/
    guard logic and the reason-code attachment all still run for real against whatever
    ``retrieve()`` actually returns for the item/turn's own question/message -- only the
    model's own wording is replaced, and only for this one item/turn.

    Originally v1 golden set (`GoldenItem`) only (DEC-144 scope); `Turn` below gained the
    same `prepared_reply` field for the same reason (a real golden-set item needing a
    deterministic model reply the live model does not reliably reproduce) -- see `Turn`'s own
    comment on its field."""

    answer: str
    groundedness: str | None = None


@dataclass(frozen=True)
class GoldenItem:
    id: str
    question: str
    ground_truth: str
    expected_doc: str | None
    version: str | None
    answerable: bool
    # T15.17.7 (exam-v2-facts): codes/terms the item's own fixture names as REQUIRED, verbatim
    # (modulo case/diacritics/whitespace -- `rag_app.eval.deterministic.check_required_facts`),
    # in a non-abstained answer. Corpus-agnostic: the fact lives in THIS item's own JSON row,
    # never hard-coded anywhere in code. Defaults to `()` (no-op) so every existing fixture row
    # without the key keeps loading unchanged.
    required_facts: tuple[str, ...] = ()
    # T15.19.3 (abstain-contract, DEC-092/118): the abstention reason code
    # (`rag_app.abstention.ABSTENTION_REASONS`) this item expects when the pipeline abstains --
    # `None` (the default, every pre-existing fixture row) means "no expectation", never
    # checked (`rag_app.eval.deterministic.check_abstention_reason`'s own no-op rule).
    expected_abstention_reason: str | None = None
    # T15.19.3 fix round 3 (DEC-144): see `PreparedReply`'s own docstring. `None` (every
    # pre-existing row, and every item that does not need one) is a no-op: `evaluate()` calls
    # the REAL chat client unchanged.
    prepared_reply: PreparedReply | None = None
    # T-corpus-eval-process (DEC-151 Q4): with 172 documents (corpus v2), a question can have
    # SEVERAL valid supporting documents (e.g. `sqli-prevent`'s own Cheat Sheet, or the
    # dedicated Query Parameterization Cheat Sheet -- both are a correct citation). `()` (the
    # default, every pre-existing row) is a no-op: `expected_doc` keeps being the single
    # source of truth, exactly as before. When non-empty, `rag_app.eval.metrics.compute_metrics`
    # counts a retrieval "hit" if ANY of these slugs was retrieved, instead of requiring the
    # one slug in `expected_doc` -- never the other way around (both fields present is not an
    # error, but only `expected_docs` is then consulted for the hit check).
    expected_docs: tuple[str, ...] = ()


def _prepared_reply_from_row(row: dict[str, Any]) -> PreparedReply | None:
    prepared = row.get("prepared_reply")
    if prepared is None:
        return None
    return PreparedReply(answer=prepared["answer"], groundedness=prepared.get("groundedness"))


def load_golden_set(path: Path = DEFAULT_GOLDEN_SET) -> list[GoldenItem]:
    """Load the golden set from a JSONL file."""
    items: list[GoldenItem] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            items.append(
                GoldenItem(
                    id=row["id"],
                    question=row["question"],
                    ground_truth=row["ground_truth"],
                    expected_doc=row.get("expected_doc"),
                    version=row.get("version"),
                    answerable=bool(row["answerable"]),
                    required_facts=tuple(row.get("required_facts", ())),
                    expected_abstention_reason=row.get("expected_abstention_reason"),
                    prepared_reply=_prepared_reply_from_row(row),
                    expected_docs=tuple(row.get("expected_docs", ())),
                )
            )
    return items


@dataclass(frozen=True)
class Turn:
    """One user message inside a dialogue and what the pipeline is expected to do with it.

    `expected_doc`/`ground_truth` only apply to turns the pipeline is expected to retrieve/answer
    (`expected_intent in {"security", "followup"}`) and are `None` otherwise. `answerable` follows
    the same rule for turns that DO carry it, but a chit-chat/ambiguous/off-topic turn MAY also set
    it explicitly to `False` (as every `off_topic` item in `eval/golden_set_v2.jsonl` does, to say
    plainly "never give an uncited answer here") rather than leaving it `None` — both spellings are
    valid; no test or metric distinguishes them (DA-14-A1-2).
    """

    message: str
    expected_intent: str
    language: str
    expected_doc: str | None = None
    answerable: bool | None = None
    ground_truth: str | None = None
    # T15.17.7 (exam-v2-facts): same meaning as `GoldenItem.required_facts` above, for a v2
    # turn. Defaults to `()`.
    required_facts: tuple[str, ...] = ()
    # T15.19.3 (abstain-contract): same meaning as `GoldenItem.expected_abstention_reason`
    # above, for a v2 turn. Defaults to `None` (no-op).
    expected_abstention_reason: str | None = None
    # T-corpus-eval-process (DEC-151 Q2, version-scoped labels): a corpus change can make a
    # question answerable that genuinely was not before (the Kubernetes hardening question
    # has no answer in v1's 9 documents, but a full Cheat Sheet in v2's 172) -- re-labelling
    # it `answerable=True` outright would make the SAME row regress the moment it is
    # evaluated against v1 (today's active corpus, which stays active through this block),
    # since v1 genuinely has no source for it. `corpus_min_version` names the first
    # `corpus_version` this turn's own `answerable`/`expected_doc`/`ground_truth`/
    # `required_facts` fields hold for; evaluated against an OLDER corpus version, the
    # `pre_version_*` fields below override them instead -- see `effective()`. `None` (every
    # pre-existing turn) is a no-op: `effective()` always returns `self` unchanged.
    corpus_min_version: int | None = None
    # Only consulted when `corpus_min_version` is set AND the evaluated corpus_version is
    # below it (see `effective()`) -- the turn's expectation AS IT WAS before the corpus
    # grew to cover it. `None`/`()` defaults are never read otherwise.
    pre_version_answerable: bool | None = None
    pre_version_expected_abstention_reason: str | None = None
    # Block `coverage-followup-eval`: the SAME `PreparedReply` mechanism `GoldenItem` (DEC-144)
    # already uses, extended to a v2 `Turn` for the SAME reason -- a real golden-set item
    # needs a REAL `sufficiency="partial"` verdict with a REAL, stated gap, but the live
    # model's own wording for that axis is not reliably reproducible run to run (observed
    # directly: the SAME question flips between a partial-coverage note and a plain answer
    # across repeated temperature-0 calls -- a live retrieval/router call is deterministic,
    # the verifier's few-token wording is not). `None` (every pre-existing turn) is a no-op:
    # `evaluate_dialogues` calls the real chat client unchanged, exactly as before this
    # block. Only consumed for a `security`/`followup` turn's `answer_from_chunks` call (see
    # that function's own comment); retrieval and the real abstention/guard logic still run
    # unmodified against whatever `retrieve()` actually returns for this turn's own message.
    prepared_reply: PreparedReply | None = None

    def __post_init__(self) -> None:
        if self.expected_intent not in ALLOWED_INTENTS:
            raise ValueError(
                f"unknown expected_intent {self.expected_intent!r}; "
                f"must be one of {sorted(ALLOWED_INTENTS)}"
            )
        if self.language not in ALLOWED_LANGUAGES:
            raise ValueError(
                f"unknown language {self.language!r}; must be one of {sorted(ALLOWED_LANGUAGES)}"
            )
        if self.answerable and not self.ground_truth:
            raise ValueError("an answerable turn needs a ground_truth")

    def effective(self, corpus_version: int | None) -> Turn:
        """Resolve this turn's expectation for a specific, CONCRETE ``corpus_version`` (a
        resolved int, e.g. from :func:`rag_app.indexing.get_active_corpus_version` -- never
        ``None``'s own "whichever is active" meaning left unresolved here, since this
        function has to compare it against ``corpus_min_version`` as a plain number).

        A no-op (returns ``self`` unchanged) whenever ``corpus_min_version`` is ``None``
        (every pre-existing turn, and every turn no corpus change has ever touched) or
        ``corpus_version is None`` (an explicit "I do not know/do not care which corpus
        this is" from a caller that never resolved it) or ``corpus_version >=
        corpus_min_version`` (the turn's own fields already describe this corpus
        correctly). Otherwise returns a COPY with ``answerable``/``expected_doc``/
        ``ground_truth``/``required_facts``/``expected_abstention_reason`` replaced by the
        `pre_version_*` ones -- e.g. the Kubernetes item evaluated against v1 reverts to
        "not answerable, below_threshold", exactly its pre-relabel behaviour, so v1's own
        results never regress because of a later corpus's relabel."""
        if self.corpus_min_version is None or corpus_version is None:
            return self
        if corpus_version >= self.corpus_min_version:
            return self
        import dataclasses

        return dataclasses.replace(
            self,
            answerable=self.pre_version_answerable,
            expected_doc=None,
            ground_truth=None,
            required_facts=(),
            expected_abstention_reason=self.pre_version_expected_abstention_reason,
        )


@dataclass(frozen=True)
class Dialogue:
    """A golden-set v2 item: one or more turns replayed in order with shared memory."""

    id: str
    turns: tuple[Turn, ...]

    def __post_init__(self) -> None:
        if not self.turns:
            raise ValueError(f"dialogue {self.id!r} has no turns")

    @property
    def is_single_turn(self) -> bool:
        return len(self.turns) == 1


def _turn_from_row(row: dict[str, Any]) -> Turn:
    return Turn(
        message=row["message"],
        expected_intent=row["expected_intent"],
        language=row["language"],
        expected_doc=row.get("expected_doc"),
        answerable=row.get("answerable"),
        ground_truth=row.get("ground_truth"),
        required_facts=tuple(row.get("required_facts", ())),
        expected_abstention_reason=row.get("expected_abstention_reason"),
        corpus_min_version=row.get("corpus_min_version"),
        pre_version_answerable=row.get("pre_version_answerable"),
        pre_version_expected_abstention_reason=row.get("pre_version_expected_abstention_reason"),
        prepared_reply=_prepared_reply_from_row(row),
    )


def _wrap_legacy_row(row: dict[str, Any]) -> Dialogue:
    """Wrap a v1 flat golden-set record (no "turns" key) into a one-turn `Dialogue`.

    Keeps v1 files (`eval/golden_set.jsonl`) loadable through the v2 loader unchanged, per
    T14.0.2 ("single-turn items = one-turn dialogues"). Every v1 item in this repo is an English
    security question, so the inferred `expected_intent`/`language` are fixed rather than guessed.
    """
    turn = Turn(
        message=row["question"],
        expected_intent="security",
        language="en",
        expected_doc=row.get("expected_doc"),
        answerable=bool(row["answerable"]),
        ground_truth=row.get("ground_truth"),
        required_facts=tuple(row.get("required_facts", ())),
        expected_abstention_reason=row.get("expected_abstention_reason"),
    )
    return Dialogue(id=row["id"], turns=(turn,))


def _dialogue_from_row(row: dict[str, Any]) -> Dialogue:
    if "turns" not in row:
        return _wrap_legacy_row(row)
    turns = tuple(_turn_from_row(t) for t in row["turns"])
    return Dialogue(id=row["id"], turns=turns)


def load_dialogues(path: Path = DEFAULT_GOLDEN_SET_V2) -> list[Dialogue]:
    """Load a golden-set v2 JSONL file (dialogue schema; v1-shaped rows are auto-wrapped)."""
    dialogues: list[Dialogue] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            dialogues.append(_dialogue_from_row(json.loads(line)))
    return dialogues
