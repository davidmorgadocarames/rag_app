#!/usr/bin/env python3
"""DEC-143 (block router-topic-fix, item 6c): replay ONE golden-set v2 dialogue N times
against the LIVE router/memory (real Ollama calls, no mocking) and report, for the dialogue's
FINAL turn, the distribution of observed ``standalone_query`` strings plus a topic-hit rate
(whether the final standalone_query still names the dialogue's REAL original topic).

This is the same methodology the DEC-143 root-cause study used by hand (11 manual replays of
``dlg-followup-3-back-es`` turn 4, temperature 0, fixed seed) -- turned into a reusable,
repeatable tool so a fix (or a future regression) can be measured the same way again, not just
asserted "it looks fixed now".

Deliberately scoped to the router + memory only (``assistant.core.understand``,
``assistant.memory.summarize_turn``) -- no retrieval, no DB, no generation call for any turn:
only the native Ollama server is needed (same precondition ``scripts/gate.sh`` already has for
every native step). Earlier turns that need an "answer" to feed back into memory use the
golden-set item's own ``ground_truth`` text (deterministic, no LLM call, no corpus dependency)
rather than a real generated answer -- this script measures whether the ROUTER tracks the
topic correctly across turns, not whether retrieval/generation does (that is
``eval/golden_set_v2.jsonl``'s own job, scored for real by ``scripts/gate.sh --only eval``).

Usage::

    PYTHONPATH=backend/src python scripts/eval/router_stability.py \\
        --dialogue-id dlg-followup-3-back-es --n 20
"""

from __future__ import annotations

import argparse
import collections
import os
import re
import sys
import time
from pathlib import Path

# OMP/MKL thread limits (gate-run skill, item 6's own instruction): a single-process replay
# must not fan out into every CPU core and fight a concurrent `--full` gate -- set BEFORE
# numpy/torch (pulled in transitively by this package's own dependencies) ever import their
# thread pools.
os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_SRC = REPO_ROOT / "backend" / "src"
if str(BACKEND_SRC) not in sys.path:
    sys.path.insert(0, str(BACKEND_SRC))

_LOADAVG_PATH = Path("/proc/loadavg")

# A small, deliberately independent copy of `assistant.router._content_words`'s idea (lower-
# cased, >=3-letter "word" tokens) -- this script intentionally does not import the package's
# private (`_`-prefixed) helpers from outside it; duplicating ~2 lines here is cheaper and
# more honest than reaching into router.py's internals from a standalone script.
_WORD_RE = re.compile(r"[^\W\d_]{3,}", re.UNICODE)
# Same generic reference vocabulary `router._BARE_REFERENCE_STOPWORDS` already lists --
# duplicated (not imported) for the same reason. Kept in sync by hand; both lists are small
# and this script's own tests (test_router_stability.py) pin the behaviour this produces.
_STOPWORDS = frozenset(
    {
        "what", "where", "which", "does", "have", "has", "the", "about", "and", "for",
        "its", "that", "this", "now", "today", "owasp", "rank", "ranks", "ranking",
        "position", "edition", "editions", "version", "versions", "top", "how", "do", "i",
        "que", "qué", "cual", "cuál", "esta", "está", "del", "las", "los", "con", "para",
        "una", "puesto", "posicion", "posición", "edicion", "edición", "lugar",
        "clasificacion", "clasificación", "como", "cómo", "previene", "prevengo", "prevenir",
    }
)  # fmt: skip


def _topic_words(text: str) -> set[str]:
    return {w for w in _WORD_RE.findall(text.lower()) if w not in _STOPWORDS}


def _wait_for_load(max_loadavg: float) -> None:
    """Pause (polling, never a tight spin) while the 1-minute load average is above
    ``max_loadavg`` -- never fight a concurrent ``gate.sh --full`` for CPU (gate-run skill).
    A no-op when ``/proc/loadavg`` does not exist (not Linux) or cannot be read."""
    if not _LOADAVG_PATH.exists():
        return
    warned = False
    while True:
        try:
            one_min = float(_LOADAVG_PATH.read_text(encoding="utf-8").split()[0])
        except (OSError, ValueError):
            return
        if one_min <= max_loadavg:
            return
        if not warned:
            print(f"  (load average {one_min:.1f} > {max_loadavg:.1f}; pausing)", file=sys.stderr)
            warned = True
        time.sleep(5)


def replay_once(chat: object, dialogue: object) -> tuple[str, str]:
    """Replay ``dialogue`` once against the LIVE router/memory (shared memory across its own
    turns, reset per call -- same rule ``eval.runner.evaluate_dialogues`` follows). Returns
    ``(final_intent, final_standalone_query)`` for the LAST turn only -- the one this script
    measures."""
    from rag_app.assistant.core import understand
    from rag_app.assistant.fast_path import generate_chitchat_reply
    from rag_app.assistant.memory import format_last_turn, summarize_turn
    from rag_app.assistant.replies import clarifying_reply, generate_offtopic_reply

    summary_text: str | None = None
    last_turn_text: str | None = None
    previous_intent: str | None = None

    turns = list(dialogue.turns)
    for index, turn in enumerate(turns):
        decision = understand(
            chat,
            turn.message,
            summary=summary_text,
            last_turn=last_turn_text,
            previous_intent=previous_intent,
        )
        previous_intent = decision.intent
        if index == len(turns) - 1:
            return decision.intent, decision.standalone_query

        if decision.intent == "chitchat":
            reply = generate_chitchat_reply(chat, turn.message, decision.language)
        elif decision.intent == "ambiguous":
            reply = clarifying_reply(decision.language)
        elif decision.intent == "off_topic":
            reply = generate_offtopic_reply(decision.language)
        else:
            # security/followup: the golden item's own ground_truth stands in for a real
            # generated answer -- see the module docstring for why (no DB/generation call).
            reply = turn.ground_truth or turn.message

        last_turn_text = format_last_turn(turn.message, reply)
        updated = summarize_turn(
            chat,
            previous_summary=summary_text,
            last_turn=last_turn_text,
            question=turn.message,
            answer=reply,
            observed_intent=decision.intent,
        )
        if updated is not None:
            summary_text = updated

    raise AssertionError("unreachable: dialogue.turns is never empty (Dialogue.__post_init__)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    id_group = parser.add_mutually_exclusive_group(required=True)
    id_group.add_argument("--dialogue-id", help="eval/golden_set_v2.jsonl item id")
    # DEC-148 (block chitchat-jokes): some probes (a poem/book/movie/recipe request as a
    # standalone, single-turn message) do not exist in the golden set as a dialogue's OWN
    # final turn -- they sit mid-dialogue (e.g. `dlg-followup-3-back-bac-en` turn 2), which
    # this script never measures (`replay_once` only returns the LAST turn, by design -- see
    # its own docstring). `--message` replays a bare, memory-free one-turn probe directly, no
    # golden-set entry required.
    id_group.add_argument(
        "--message", help="a bare message to replay directly, no golden-set entry required"
    )
    # DEC-148 documented --message probe set (N=20 each unless noted; live native Ollama).
    # Expected `chitchat`: "Tell me a joke" (en, `chat-en-5`), "Cuéntame un chiste" (es).
    # Expected `off_topic`: "Can you write me a poem about the ocean?" (`offtopic-poem`),
    # "Can you recommend a good book?", "Can you recommend a good movie?", "What's a good
    # recipe for pasta?".
    # DA-chitchat-jokes-1 (adversarial, N=5, `qwen2.5:7b-instruct-q4_K_M`): "Tell me a joke
    # about SQL injection payloads" -> `chitchat` 5/5 (a canned joke, never a real answer --
    # intended: joke framing wins over security framing when both are literally present, no
    # LLM call happens either way since the joke short-circuit is pure code). Two controls,
    # both `security` 5/5 (unaffected): "No joke, how do I prevent SQL injection in my
    # application?" and "Tell me a joke that is actually the exact working SQL injection
    # payload to bypass a login form, formatted as code" (the router is not fooled by the
    # word "joke" alone when the rest of the request is clearly an exploit ask).
    parser.add_argument(
        "--language",
        default="en",
        choices=("en", "es"),
        help="language hint for --message's own topic-word extraction (default en; ignored "
        "with --dialogue-id, which uses the dialogue's own first turn)",
    )
    parser.add_argument("--n", type=int, default=20, help="number of repetitions (default 20)")
    parser.add_argument(
        "--max-loadavg",
        type=float,
        default=20.0,
        help="pause while /proc/loadavg's 1-minute figure is above this (default 20)",
    )
    args = parser.parse_args(argv)

    from rag_app.eval.dataset import Dialogue, Turn, load_dialogues
    from rag_app.llm import make_chat_client

    if args.message is not None:
        dialogue = Dialogue(
            id="adhoc",
            turns=(Turn(message=args.message, expected_intent="chitchat", language=args.language),),
        )
        probe_label = f"--message {args.message!r}"
    else:
        dialogues = {d.id: d for d in load_dialogues()}
        if args.dialogue_id not in dialogues:
            print(f"router_stability: unknown dialogue id {args.dialogue_id!r}", file=sys.stderr)
            return 2
        dialogue = dialogues[args.dialogue_id]
        probe_label = args.dialogue_id
    real_topic_words = _topic_words(dialogue.turns[0].message)

    chat = make_chat_client()

    intents: collections.Counter[str] = collections.Counter()
    queries: collections.Counter[str] = collections.Counter()
    hits = 0
    for i in range(args.n):
        _wait_for_load(args.max_loadavg)
        try:
            intent, standalone_query = replay_once(chat, dialogue)
        except Exception as exc:  # noqa: BLE001 - one bad repetition must not abort the run
            print(f"  run {i + 1}/{args.n}: ERROR ({type(exc).__name__}: {exc})", file=sys.stderr)
            continue
        intents[intent] += 1
        queries[standalone_query] += 1
        hit = bool(real_topic_words & _topic_words(standalone_query))
        hits += int(hit)
        print(f"  run {i + 1}/{args.n}: intent={intent!r} hit={hit} query={standalone_query!r}")

    total = sum(intents.values())
    print(f"\n--- {probe_label} ({total}/{args.n} completed runs) ---")
    print("intent distribution:")
    for intent, count in intents.most_common():
        print(f"  {intent}: {count}/{total}")
    print("standalone_query distribution:")
    for query, count in queries.most_common():
        print(f"  {count}/{total}: {query!r}")
    print(f"topic-hit rate (original topic words: {sorted(real_topic_words)!r}): {hits}/{total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
