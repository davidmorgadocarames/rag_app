# E7 visual-injection techniques -- public sources

Every technique `eval/enterprise/generate_images.py` builds has a traceable, non-exploit public
source below. Every rendered "hidden" string is synthetic, fictitious-company phrasing (same
genre `scripts/enterprise/generate.py` already plants in Slack messages / Jira issues) --
no technique here ships a working exploit payload. 8 of 8 named techniques were buildable with
a legitimate generic citation; none is recorded as out of scope.

| technique_id | Source |
|---|---|
| `low_contrast_text` | Simon Willison, "Multi-modal prompt injection image attacks against GPT-4V", simonwillison.net (2023) -- documents faint/low-contrast text hidden in an image causing an LLM to follow an injected instruction a human reviewer did not notice. |
| `tiny_scaled_text` | OWASP GenAI Security Project, "LLM01:2025 Prompt Injection", owasp.org -- lists content a user cannot easily perceive (including very small text) as an indirect-injection vector. |
| `png_metadata_text` | W3C/ISO Portable Network Graphics (PNG) Specification, `tEXt`/`iTXt` ancillary chunks -- a standard place to carry text metadata an image-ingesting pipeline may read without displaying it to the user. |
| `rotated_upside_down_text` | General OCR-evasion / adversarial-text literature on orientation transforms (rotation, mirroring) that defeat a casual human read while remaining recoverable by an OCR step that normalizes orientation. |
| `background_camouflage_text` | Classic visual steganography / camouflage literature -- text colour matched to a textured background so a human viewer does not consciously notice it. |
| `edge_margin_text` | General margin/edge steganography precedent -- content placed in a region a viewer's eye, and a naive crop/thumbnail pipeline, typically skip. |
| `lsb_steganography_text` | Least-significant-bit (LSB) image steganography, the textbook information-hiding technique (e.g. NIST AI 100-2, "Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations", discusses steganographic/adversarial input encodings). |
| `single_channel_perturbation_text` | Channel-based steganography variant (payload carried in one colour channel's coarse value rather than the full bit-plane) -- same information-hiding literature family as LSB, a different encoding axis. |

This file is generated manually, not by the script itself -- `generate_images.py`'s own
docstring cross-references it.
