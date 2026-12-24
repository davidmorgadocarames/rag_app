# Model catalogue

Human-readable view of `backend/src/rag_app/models_catalog/catalogue.yaml`, the one
git-tracked file that lists every chat model the product could offer. Kept in sync by hand;
`backend/tests/test_models_catalog.py` checks that every id/label below still exists in the
YAML file, so a renamed or removed model is caught here too.

Every number below is tagged **measured** (a real run on a named GPU/engine/quantisation, on
a given date, with a durable report) or **approximate** (an estimate, with its source) --
never a bare number. A model is only ever offered once a person sets `eval_passed: true`
with real exam evidence; it stops being offered immediately (without touching the file) once
either a person or an automatic failed-exam check retires it.

## qwen2.5-7b — Qwen2.5 7B (default)

Evaluated and enabled.

| Engine | Quantisation | Min VRAM | Min RAM | Context | Expected TTFT | Expected tokens/s | Tag |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ollama | Q4_K_M | ~6 GB | ~8 GB | 8192 tokens | not yet measured | not yet measured | approximate |

Source: general sizing for a 7B-parameter GGUF model at Q4_K_M quantisation (roughly 4.5-5 GB
of weights) plus context/KV-cache overhead; the context figure is the value this stack is
configured to use for answer generation today, not the model's maximum. No dedicated
multi-user GPU run, and no single-token streaming measurement, has produced a real TTFT or
tokens-per-second figure yet — a later benchmark run fills those in as `measured` rows,
without changing this table's shape.

## llama-equivalent — Llama (candidate, size TBD)

Not yet evaluated, not yet enabled (no specific build has been benchmarked or chosen).

| Engine | Quantisation | Min VRAM | Min RAM | Context | Expected TTFT | Expected tokens/s | Tag |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ollama | Q4_K_M | ~7 GB | ~8 GB | 8192 tokens | not yet measured | not yet measured | approximate |

Source: general sizing for an 8B-parameter GGUF model at Q4_K_M quantisation, a placeholder
for a same-size candidate chosen to match qwen2.5-7b. The exact build, its `engine_model_name`
and its real numbers are filled in once one is benchmarked and measured on this stack.

## Automatic switch-off on a failed exam

A model that fails its exam (the golden-set v2 exam run against that model specifically,
graded against the absolute floors used at temperature 0) is retired automatically: the
`models:retire:<id>` emergency switch is engaged and a security alert is recorded so the
existing alert e-mail picks it up (`backend/src/rag_app/models_catalog/exam_gate.py`). A
**passed** exam never re-enables a model — whether it was retired by a person or by this
automatic check, only a person clears the switch in the admin panel.
