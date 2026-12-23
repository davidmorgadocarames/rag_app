"""Pure claim-reading tests: MFA factor detection and group-claim extraction, both run on a
plain dict -- no network, no crypto, no DB."""

from __future__ import annotations

from rag_app.sso import claims


def test_amr_with_an_mfa_factor_counts() -> None:
    assert claims.claim_shows_mfa({"amr": ["pwd", "otp"]}) is True


def test_amr_with_password_only_does_not_count() -> None:
    assert claims.claim_shows_mfa({"amr": ["pwd"]}) is False


def test_amr_as_a_bare_string_is_tolerated() -> None:
    assert claims.claim_shows_mfa({"amr": "otp"}) is True


def test_acr_alone_can_satisfy_it() -> None:
    assert claims.claim_shows_mfa({"acr": "mfa"}) is True


def test_no_amr_or_acr_at_all_does_not_count() -> None:
    assert claims.claim_shows_mfa({}) is False


def test_amr_fpt_alone_does_not_count() -> None:  # single-factor biometric alone
    assert claims.claim_shows_mfa({"amr": ["fpt"]}) is False


def test_amr_swk_alone_does_not_count() -> None:  # possession of a software key alone
    assert claims.claim_shows_mfa({"amr": ["swk"]}) is False


def test_acr_assurance_level_string_does_not_count() -> None:
    assert claims.claim_shows_mfa({"acr": "urn:mace:incommon:iap:silver"}) is False


def test_group_values_reads_the_configured_claim_name() -> None:
    assert claims.group_values({"groups": ["engineering", "leadership"]}, "groups") == [
        "engineering",
        "leadership",
    ]


def test_group_values_is_configurable_by_claim_name() -> None:
    assert claims.group_values({"memberOf": ["hr"]}, "memberOf") == ["hr"]


def test_group_values_tolerates_a_bare_string() -> None:
    assert claims.group_values({"groups": "engineering"}, "groups") == ["engineering"]


def test_group_values_with_a_missing_claim_is_an_empty_list_not_an_error() -> None:
    assert claims.group_values({}, "groups") == []


def test_group_values_with_an_unexpected_shape_is_an_empty_list_not_an_error() -> None:
    assert claims.group_values({"groups": {"not": "a list"}}, "groups") == []
