# Source: OWASP ASVS 5.0.0 (official machine-readable release)

- **File kept here:** `OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json`
  (the "flat" variant: one JSON object per leaf requirement with an explicit `L` level field,
  chosen over the nested `en.json` because it lets `scripts/security/asvs_matrix.py` filter
  `L in ("1", "2")` directly without walking a chapter/section tree).
- **Release tag:** `v5.0.0_release` — published 2025-05-30T09:35:31Z (confirmed via the GitHub
  Releases API on 2026-12-15, the same day this file was downloaded; the `latest` tag on
  OWASP/ASVS is the pre-release "Bleeding Edge" draft of a future version, not this one).
- **Download URL:**
  `https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json`
- **SHA-256 of the file kept in this directory:**
  `8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311`
- **Licence:** OWASP/ASVS is released under **CC BY-SA 4.0** (Creative Commons Attribution
  Share-Alike 4.0 International), confirmed via the GitHub repository licence API
  (`spdx_id: CC-BY-SA-4.0`). Attribution: **OWASP Application Security Verification Standard,
  version 5.0.0, © The OWASP Foundation, https://owasp.org/www-project-application-security-verification-standard/**.
  This repository redistributes the unmodified official JSON file under the same licence;
  `docs/security/ASVS_L2_MATRIX.md` (derived from it) carries the same attribution notice.
- **Why L ≤ 2 only:** this project targets ASVS **Level 2** (DEC- per Phase 22 scope); Level 1
  requirements are a strict subset of Level 2 in the 5.0.0 numbering (every `L="1"` row is also
  required at L2), so `docs/security/ASVS_L2_MATRIX.md` includes both `L="1"` and `L="2"` rows
  (253 of the file's 345 total requirement rows; the other 92 are `L="3"`-only and out of scope).
