# scripts/attack/detect/privilege_escalation.jq — privilege escalation category (see
# docs/security/DETECTION.md). Matches rag_app.audit.EVENT_ROLE_CHANGE and
# EVENT_ADMIN_ACTION in an exported audit-log JSON Lines file.
select(.event_type as $t | ["role_change", "admin_action"] | index($t) != null)
