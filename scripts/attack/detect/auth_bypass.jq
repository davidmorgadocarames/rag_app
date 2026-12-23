# scripts/attack/detect/auth_bypass.jq — auth bypass / lockout evasion category (see
# docs/security/DETECTION.md). Matches rag_app.audit.EVENT_LOGIN_FAILURE, EVENT_LOCKOUT,
# EVENT_MFA_LOCKOUT and EVENT_MFA_STEPUP_FAILURE in an exported audit-log JSON Lines file.
select(.event_type as $t | ["login_failure", "lockout", "mfa_lockout", "mfa_stepup_failure"] | index($t) != null)
