# scripts/attack/detect/tool_abuse.jq — tool / API abuse category (see
# docs/security/DETECTION.md). Matches rag_app.audit.EVENT_RATE_LIMIT_BLOCK in an exported
# audit-log JSON Lines file.
select(.event_type == "rate_limit_block")
