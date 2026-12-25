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
| ffuf | MIT | Not yet wrapped (planned for a later piece of work) |
| Nikto | GNU GPL v2 | Not yet wrapped |
| Wapiti | GNU GPL v2 | Not yet wrapped |
| Schemathesis | MIT | Not yet wrapped |
| garak | Apache License 2.0 | Not yet wrapped |

None of the licences above restrict this project's use (self-attack, no redistribution of the
tool images, no modification shipped back) — the GPL-licensed tools (sqlmap, Nikto, Wapiti)
are run as unmodified upstream images, never built into this repo's own shipped artefacts.
