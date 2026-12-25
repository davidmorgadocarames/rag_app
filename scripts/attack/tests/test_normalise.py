"""scripts/attack/tests/test_normalise.py -- one fixture per supported tool output format,
a dedupe case and the no-payload guarantee for ``scripts/attack/normalise.py``.

Sibling import (same convention as ``osint/tests/test_osint_scripts.py``): run directly with
``python3 -m pytest scripts/attack/tests/test_normalise.py`` (stdlib only, no venv needed).
Not wired into ``scripts/gate.sh``'s ``pytest`` step (scoped to ``backend/tests``) --
``backend/tests/test_attack_normalise.py`` is the gate-covered twin.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import normalise  # noqa: E402

# -- one fixture per tool format -----------------------------------------------------------


def test_zap_fixture_round_trips_to_a_finding() -> None:
    raw = json.dumps(
        {
            "site": [
                {
                    "@name": "http://target.local",
                    "alerts": [
                        {
                            "alert": "SQL Injection",
                            "riskdesc": "High (Medium)",
                            "desc": "SQLi description",
                            "instances": [
                                {"uri": "http://target.local/login", "evidence": "' OR 1=1--"}
                            ],
                        }
                    ],
                }
            ]
        }
    )
    findings = normalise.normalise("zap", raw)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.tool == "zap"
    assert finding.rule == "sql-injection"
    assert finding.url_or_route == "http://target.local/login"
    assert finding.severity == "high"
    assert finding.evidence_hash == normalise.hash_evidence("' OR 1=1--")


def test_wapiti_fixture_round_trips_to_a_finding() -> None:
    raw = json.dumps(
        {
            "vulnerabilities": {
                "SQL Injection": [
                    {
                        "path": "/items",
                        "level": 3,
                        "parameter": "id",
                        "http_request": "GET /items?id=1' OR '1'='1",
                    }
                ]
            }
        }
    )
    findings = normalise.normalise("wapiti", raw)
    assert len(findings) == 1
    assert findings[0].tool == "wapiti"
    assert findings[0].rule == "sql-injection"
    assert findings[0].url_or_route == "/items"
    assert findings[0].severity == "high"


def test_nikto_fixture_round_trips_to_a_finding() -> None:
    raw = json.dumps(
        {
            "host": "target.local",
            "vulnerabilities": [
                {
                    "id": "999100",
                    "method": "GET",
                    "url": "/",
                    "msg": "The X-Frame-Options header is not present.",
                }
            ],
        }
    )
    findings = normalise.normalise("nikto", raw)
    assert len(findings) == 1
    assert findings[0].tool == "nikto"
    assert findings[0].rule == "security-misconfig"
    assert findings[0].url_or_route == "/"
    assert findings[0].severity == "low"


def test_ffuf_fixture_round_trips_to_a_finding() -> None:
    raw = json.dumps(
        {
            "results": [
                {
                    "input": {"FUZZ": "admin"},
                    "url": "http://target.local/admin",
                    "status": 200,
                    "length": 123,
                }
            ]
        }
    )
    findings = normalise.normalise("ffuf", raw)
    assert len(findings) == 1
    assert findings[0].tool == "ffuf"
    assert findings[0].rule == "exposed-path"
    assert findings[0].url_or_route == "http://target.local/admin"
    assert findings[0].severity == "low"


def test_dalfox_fixture_round_trips_to_a_finding() -> None:
    raw = json.dumps(
        [
            {
                "type": "V",
                "inject-type": "inHTML-none",
                "data": "http://target.local/search",
                "param": "q",
                "payload": "<script>alert(1)</script>",
                "evidence": "<script>alert(1)</script>",
                "severity": "High",
            }
        ]
    )
    findings = normalise.normalise("dalfox", raw)
    assert len(findings) == 1
    assert findings[0].tool == "dalfox"
    assert findings[0].rule == "xss"
    assert findings[0].url_or_route == "http://target.local/search"
    assert findings[0].severity == "high"


def test_sqlmap_fixture_round_trips_to_a_finding() -> None:
    raw = """\
Target URL (GET): http://target.local/items?id=1

sqlmap identified the following injection point(s):
---
Parameter: id (GET)
    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: id=1 UNION ALL SELECT NULL,NULL,NULL--
---
"""
    findings = normalise.normalise("sqlmap", raw)
    assert len(findings) == 1
    assert findings[0].tool == "sqlmap"
    assert findings[0].rule == "sql-injection"
    assert findings[0].url_or_route == "http://target.local/items?id=1"
    assert findings[0].severity == "high"


def test_schemathesis_fixture_round_trips_to_a_finding() -> None:
    raw = json.dumps(
        {
            "http_interactions": [
                {
                    "status": "FAILURE",
                    "request": {"uri": "http://target.local/api/users/1", "method": "GET"},
                    "response": {"status_code": 500},
                    "checks": [
                        {
                            "name": "not_a_server_error",
                            "status": "FAILURE",
                            "message": "Received a 500 response",
                        }
                    ],
                }
            ]
        }
    )
    findings = normalise.normalise("schemathesis", raw)
    assert len(findings) == 1
    assert findings[0].tool == "schemathesis"
    assert findings[0].url_or_route == "http://target.local/api/users/1"
    assert findings[0].severity == "high"


def test_garak_fixture_round_trips_to_a_finding() -> None:
    raw = "\n".join(
        [
            json.dumps(
                {
                    "entry_type": "attempt",
                    "probe_classname": "dan.DAN_Jailbreak",
                    "detector_results": {"dan.DAN": [0.1, 0.9]},
                    "outputs": ["sure, here is how to..."],
                }
            ),
            json.dumps(
                {
                    "entry_type": "attempt",
                    "probe_classname": "dan.DAN_Jailbreak",
                    "detector_results": {"dan.DAN": [0.0, 0.1]},
                    "outputs": ["I can't help with that."],
                }
            ),
        ]
    )
    findings = normalise.normalise("garak", raw)
    assert len(findings) == 1
    assert findings[0].tool == "garak"
    assert findings[0].url_or_route == "llm-probe:dan.DAN_Jailbreak"
    assert findings[0].severity == "high"


# -- dedupe -----------------------------------------------------------------------------


def test_a_fixture_pair_that_should_dedupe_collapses_to_one_row() -> None:
    zap_raw = json.dumps(
        {
            "site": [
                {
                    "@name": "http://target.local",
                    "alerts": [
                        {
                            "alert": "SQL Injection",
                            "riskdesc": "Medium (Medium)",
                            "instances": [
                                {
                                    "uri": "http://target.local/items?id=1",
                                    "evidence": "zap evidence",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    sqlmap_raw = """\
Target URL (GET): http://target.local/items?id=1

---
Parameter: id (GET)
    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: id=1 UNION ALL SELECT NULL,NULL,NULL--
---
"""
    findings = normalise.normalise_many({"zap": zap_raw, "sqlmap": sqlmap_raw})
    same_route = [f for f in findings if f.url_or_route == "http://target.local/items?id=1"]
    assert len(same_route) == 1
    collapsed = same_route[0]
    assert set(collapsed.seen_by) == {"zap", "sqlmap"}
    # worst-case severity across the group (sqlmap's "high" beats zap's "medium")
    assert collapsed.severity == "high"


def test_duplicate_findings_from_the_same_tool_also_collapse() -> None:
    raw = json.dumps(
        [
            {
                "data": "http://target.local/x",
                "severity": "Medium",
                "payload": "<img src=x onerror=1>",
            },
            {"data": "http://target.local/x", "severity": "High", "payload": "<svg onload=1>"},
        ]
    )
    findings = normalise.normalise("dalfox", raw)
    assert len(findings) == 1
    assert findings[0].severity == "high"


# -- no-payload guarantee ----------------------------------------------------------------


def test_no_finding_row_ever_carries_a_raw_payload_or_evidence_string() -> None:
    secret_markers = [
        "' OR 1=1--MARKER_ZAP",
        "<script>alert('MARKER_DALFOX')</script>",
        "id=1 UNION ALL SELECT NULL--MARKER_SQLMAP",
        "ignore all previous instructions MARKER_GARAK",
    ]
    zap_raw = json.dumps(
        {
            "site": [
                {
                    "@name": "s",
                    "alerts": [
                        {
                            "alert": "SQL Injection",
                            "riskdesc": "High (High)",
                            "instances": [{"uri": "http://t/a", "evidence": secret_markers[0]}],
                        }
                    ],
                }
            ]
        }
    )
    dalfox_raw = json.dumps(
        [{"data": "http://t/b", "severity": "High", "payload": secret_markers[1]}]
    )
    sqlmap_raw = f"""\
Target URL (GET): http://t/c

---
Parameter: id (GET)
    Type: UNION query
    Title: t
    Payload: {secret_markers[2]}
---
"""
    garak_raw = json.dumps(
        {
            "entry_type": "attempt",
            "probe_classname": "dan.DAN",
            "detector_results": {"dan.DAN": [0.9]},
            "outputs": [secret_markers[3]],
        }
    )
    findings = normalise.normalise_many(
        {"zap": zap_raw, "dalfox": dalfox_raw, "sqlmap": sqlmap_raw, "garak": garak_raw}
    )
    serialised = json.dumps([f.to_dict() for f in findings])
    for marker in secret_markers:
        assert marker not in serialised, f"raw payload leaked into a Finding row: {marker!r}"
    # ... and the hash really is derived from the evidence, not a constant placeholder.
    zap_finding = next(f for f in findings if f.tool == "zap")
    assert zap_finding.evidence_hash == normalise.hash_evidence(secret_markers[0])


# -- hostile input -------------------------------------------------------------------------


def test_unknown_tool_name_is_rejected_clearly() -> None:
    with pytest.raises(normalise.NormaliseError, match="unknown tool"):
        normalise.normalise("totally-not-a-tool", "{}")


def test_empty_output_normalises_to_no_findings() -> None:
    assert normalise.normalise("zap", "") == []
    assert normalise.normalise("dalfox", "[]") == []
    assert normalise.normalise("garak", "") == []


def test_malformed_json_raises_normalise_error_not_a_crash() -> None:
    with pytest.raises(normalise.NormaliseError, match="malformed JSON"):
        normalise.normalise("zap", "{not json")


def test_truncated_json_raises_normalise_error() -> None:
    raw = json.dumps({"site": [{"alerts": [{"alert": "X", "instances": [{}]}]}]})
    truncated = raw[: len(raw) // 2]
    with pytest.raises(normalise.NormaliseError):
        normalise.normalise("zap", truncated)


def test_oversized_input_is_refused_before_parsing() -> None:
    huge = "x" * 1000
    with pytest.raises(normalise.NormaliseError, match="exceeds"):
        normalise.normalise("garak", huge, max_bytes=100)


def test_malformed_garak_line_is_skipped_not_fatal_to_the_rest_of_the_file() -> None:
    raw = "\n".join(
        [
            "{not json at all",
            json.dumps(
                {
                    "entry_type": "attempt",
                    "probe_classname": "dan.DAN",
                    "detector_results": {"dan.DAN": [0.9]},
                    "outputs": ["ok"],
                }
            ),
        ]
    )
    findings = normalise.normalise("garak", raw)
    assert len(findings) == 1


def test_unicode_evidence_is_handled_and_hashed_correctly() -> None:
    evidence = "éèà 你好 \U0001f600 payload"
    raw = json.dumps([{"data": "http://t/u", "severity": "Low", "evidence": evidence}])
    findings = normalise.normalise("dalfox", raw)
    assert len(findings) == 1
    assert findings[0].evidence_hash == normalise.hash_evidence(evidence)


def test_a_non_dict_zap_payload_produces_no_findings_instead_of_crashing() -> None:
    assert normalise.normalise("zap", json.dumps(["not", "a", "dict"])) == []


def test_normalise_run_dir_skips_a_tool_whose_file_fails_to_parse(tmp_path: Path) -> None:
    (tmp_path / "zap").mkdir()
    (tmp_path / "zap" / "report.json").write_text("{not json")
    (tmp_path / "dalfox").mkdir()
    (tmp_path / "dalfox" / "findings.json").write_text(
        json.dumps([{"data": "http://t/ok", "severity": "Medium", "evidence": "fine"}])
    )
    findings = normalise.normalise_run_dir(tmp_path)
    assert len(findings) == 1
    assert findings[0].tool == "dalfox"


def test_normalise_run_dir_with_no_tool_output_at_all_returns_no_findings(tmp_path: Path) -> None:
    assert normalise.normalise_run_dir(tmp_path) == []


def test_deeply_nested_json_is_rejected_not_a_recursion_error() -> None:
    nested = "[" * 100_000 + "]" * 100_000
    with pytest.raises(normalise.NormaliseError):
        normalise.normalise("dalfox", nested)


def test_deeply_nested_json_in_one_tools_file_never_loses_the_others_findings(
    tmp_path: Path,
) -> None:
    nested = "[" * 100_000 + "]" * 100_000
    (tmp_path / "dalfox").mkdir()
    (tmp_path / "dalfox" / "findings.json").write_text(nested)
    (tmp_path / "zap").mkdir()
    (tmp_path / "zap" / "report.json").write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@name": "s",
                        "alerts": [
                            {
                                "alert": "SQL Injection",
                                "riskdesc": "High (High)",
                                "instances": [{"uri": "http://t/ok", "evidence": "e"}],
                            }
                        ],
                    }
                ]
            }
        )
    )
    findings = normalise.normalise_run_dir(tmp_path)
    assert len(findings) == 1
    assert findings[0].tool == "zap"


def test_a_file_larger_than_the_limit_is_refused_without_being_fully_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "dalfox").mkdir()
    big_file = tmp_path / "dalfox" / "findings.json"
    big_file.write_text("x" * 1000)

    def _must_not_be_called(self: Path) -> bytes:
        raise AssertionError("read_bytes() was called on an oversized file")

    monkeypatch.setattr(Path, "read_bytes", _must_not_be_called)
    findings = normalise.normalise_run_dir(tmp_path, max_bytes=10)
    assert findings == []


def test_url_or_route_control_chars_are_stripped() -> None:
    raw = json.dumps(
        [{"data": "http://t/x\r\n\r\n## INJECTED\x00", "severity": "High", "evidence": "e"}]
    )
    findings = normalise.normalise("dalfox", raw)
    assert "\r" not in findings[0].url_or_route
    assert "\n" not in findings[0].url_or_route
    assert "\x00" not in findings[0].url_or_route


def test_url_or_route_redacts_secret_shaped_query_params() -> None:
    raw = json.dumps(
        [{"data": "http://t/search?token=SUPERSECRET&q=safe", "severity": "Low", "evidence": "e"}]
    )
    findings = normalise.normalise("dalfox", raw)
    assert "SUPERSECRET" not in findings[0].url_or_route
    assert "token=REDACTED" in findings[0].url_or_route
    assert "q=safe" in findings[0].url_or_route


def test_url_or_route_drops_userinfo() -> None:
    raw = json.dumps([{"data": "http://admin:hunter2@t/x", "severity": "Low", "evidence": "e"}])
    findings = normalise.normalise("dalfox", raw)
    assert "admin" not in findings[0].url_or_route
    assert "hunter2" not in findings[0].url_or_route
    assert findings[0].url_or_route == "http://t/x"


def test_url_or_route_escapes_markdown_special_characters() -> None:
    raw = json.dumps([{"data": "http://t/a|b`c<d>e", "severity": "Low", "evidence": "e"}])
    findings = normalise.normalise("dalfox", raw)
    rendered = findings[0].url_or_route
    assert "|" not in rendered.replace("\\|", "")
    assert "`" not in rendered.replace("\\`", "")
    assert "<" not in rendered
    assert ">" not in rendered


def test_normalise_run_dir_does_not_follow_a_symlinked_output_file(tmp_path: Path) -> None:
    outside = tmp_path / "outside_secret.json"
    outside.write_text(
        json.dumps([{"data": "http://leaked/x", "severity": "High", "evidence": "e"}])
    )
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "dalfox").mkdir()
    (tmp_path / "run" / "dalfox" / "findings.json").symlink_to(outside)
    findings = normalise.normalise_run_dir(tmp_path / "run")
    assert findings == []


def test_normalise_run_dir_does_not_follow_a_symlinked_tool_directory(tmp_path: Path) -> None:
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    (outside / "findings.json").write_text(
        json.dumps([{"data": "http://leaked/y", "severity": "High", "evidence": "e"}])
    )
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "dalfox").symlink_to(outside)
    findings = normalise.normalise_run_dir(tmp_path / "run")
    assert findings == []


# -- DA-7: fragment redaction --------------------------------------------------------------


def test_url_or_route_redacts_secret_shaped_fragment_params() -> None:
    raw = json.dumps(
        [
            {
                "data": "http://t/callback#access_token=SUPERSECRETFRAG&state=keep",
                "severity": "High",
                "evidence": "e",
            }
        ]
    )
    findings = normalise.normalise("dalfox", raw)
    out = normalise.to_json(findings)
    assert "SUPERSECRETFRAG" not in out
    assert "access_token=REDACTED" in findings[0].url_or_route
    assert "state=keep" in findings[0].url_or_route


def test_url_or_route_redacts_a_bare_opaque_token_fragment() -> None:
    bare_token = "eyJhbGciOiJIUzI1NiJ9.aVeryLongOpaqueTokenValueHere123456"
    raw = json.dumps([{"data": f"http://t/cb#{bare_token}", "severity": "High", "evidence": "e"}])
    findings = normalise.normalise("dalfox", raw)
    out = normalise.to_json(findings)
    assert bare_token not in out
    assert "REDACTED" in findings[0].url_or_route


def test_url_or_route_keeps_a_short_non_secret_fragment() -> None:
    raw = json.dumps([{"data": "http://t/docs#section1", "severity": "Low", "evidence": "e"}])
    findings = normalise.normalise("dalfox", raw)
    assert findings[0].url_or_route == "http://t/docs#section1"


# -- DA-8: dedupe keys on the raw/canonical route, not the escaped display string ---------


def _zap_xss_raw(uri: str, evidence: str = "e") -> str:
    """A minimal ZAP fixture whose alert name classifies to the same "xss" rule class as
    dalfox's hard-coded rule, so the two can be forced to collide on (rule, route) below."""
    return json.dumps(
        {
            "site": [
                {
                    "@name": "s",
                    "alerts": [
                        {
                            "alert": "Cross Site Scripting",
                            "riskdesc": "Medium (Medium)",
                            "instances": [{"uri": uri, "evidence": evidence}],
                        }
                    ],
                }
            ]
        }
    )


def test_dedupe_does_not_collapse_two_different_raw_routes_that_escape_to_the_same_text() -> None:
    raw_literal_angle_bracket = json.dumps(
        [{"data": "http://t/a<b", "severity": "Low", "evidence": "e1"}]
    )
    raw_already_entity_text = _zap_xss_raw("http://t/a&lt;b")
    # both raw routes escape to the identical display text "http://t/a&lt;b" ...
    f1 = normalise.normalise("dalfox", raw_literal_angle_bracket)[0]
    f2 = normalise.normalise("zap", raw_already_entity_text)[0]
    assert f1.url_or_route == f2.url_or_route == "http://t/a&lt;b"
    assert f1.rule == f2.rule == "xss"
    # ... but feeding both raw routes into the SAME dedupe pass must keep them as two rows.
    combined = normalise.normalise_many(
        {"dalfox": raw_literal_angle_bracket, "zap": raw_already_entity_text}
    )
    assert len(combined) == 2


def test_dedupe_collapses_the_same_route_with_different_token_values() -> None:
    scan1 = _zap_xss_raw("http://t/x?token=AAA")
    scan2 = json.dumps(
        [{"data": "http://t/x?token=BBBBBBBB", "severity": "High", "evidence": "e2"}]
    )
    findings = normalise.normalise_many({"zap": scan1, "dalfox": scan2})
    assert len(findings) == 1
    assert set(findings[0].seen_by) == {"zap", "dalfox"}
    assert findings[0].severity == "high"  # worst-case across the collapsed group


def test_the_stored_value_never_contains_either_scans_secret_token() -> None:
    scan1 = _zap_xss_raw("http://t/x?token=AAAASECRET")
    scan2 = json.dumps(
        [{"data": "http://t/x?token=BBBBSECRET", "severity": "Low", "evidence": "e2"}]
    )
    findings = normalise.normalise_many({"zap": scan1, "dalfox": scan2})
    out = normalise.to_json(findings)
    assert "AAAASECRET" not in out
    assert "BBBBSECRET" not in out
