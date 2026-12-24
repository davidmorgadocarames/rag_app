# scripts/attack/detect/data_exfiltration.jq — data exfiltration signal category (see
# docs/security/DETECTION.md). Matches rag_app.audit.EVENT_EXPORT_DOWNLOADED in an exported
# audit-log JSON Lines file (the data-export feature is currently dormant, but the event
# type is recorded whenever that code path runs).
select(.event_type == "export_downloaded")
