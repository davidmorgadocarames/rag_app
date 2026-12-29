# security-lab — tool licences

Recorded from each project's publicly documented licence. **Not re-verified against the
pinned artefact yet** (confirming the licence file inside the actual pulled image/package is
part of the pending digest-resolution step; if a pull ever shows a different licence than
listed here, update this row and say why).

| Tool | Licence | Notes |
|---|---|---|
| OWASP ZAP | Apache License 2.0 | Already used in `scripts/gate.sh`'s passive baseline scan |
| Nuclei | MIT | ProjectDiscovery |
| Dalfox | MIT | |
| sqlmap | GNU GPL v2 | Copyleft — used read-only against our own throwaway lab target, never redistributed/modified in this repo |
| OWASP Juice Shop | MIT | Positive-control target only, never attacked for real findings (RoE §1) |
| Promptfoo | MIT | |
| Mailpit | MIT | Already used in `docker-compose.yml`/`compose.gate.yml` |
| ffuf | MIT | `scripts/attack/ffuf.sh` |
| Nikto | GNU GPL v2 | `scripts/attack/nikto.sh` |
| Wapiti | GNU GPL v2 | `scripts/attack/wapiti.sh` |
| Schemathesis | MIT | `scripts/attack/schemathesis.sh` |
| garak | Apache License 2.0 | `scripts/attack/garak.sh` — targets the lab's own Ollama container only |

None of the licences above restrict this project's use (self-attack, no redistribution of the
tool images, no modification shipped back) — the GPL-licensed tools (sqlmap, Nikto, Wapiti)
are run as unmodified upstream images, never built into this repo's own shipped artefacts.
