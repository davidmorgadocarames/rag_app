"""T15.10.4 (DEC-123): `private_names.py` gains a wording denylist so a public doc never
reveals this project was built as a personal portfolio/CV piece, a university assignment or
for a job interview. Each test reproduces a real pre-fix line from this repo (already
reworded on disk) or a legitimate technical line that must keep passing.
"""

from __future__ import annotations

from pathlib import Path

from rag_app.devtools import private_names


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_denylisted_words_are_caught(tmp_path: Path) -> None:
    doc = _write(
        tmp_path / "doc.md",
        "It is also a portfolio project built as coursework.\n"
        "A recorded video replaces a live walkthrough for interviews.\n"
        "Ask a recruiter for TFM or TFG credit.\n",
    )
    hits = private_names.check_wording(doc)
    assert [h.line for h in hits] == [1, 2, 3]
    assert private_names.main([str(doc)]) == 1


def test_student_funding_phrase_is_caught(tmp_path: Path) -> None:
    """The exact pre-fix reveal this repo carried (`adr_azure_freeze.md`): an $86
    student credit/budget tells a reader this project was funded as a student project."""
    doc = _write(
        tmp_path / "doc.md",
        "Azure's fixed cost runs against an 86 $ student credit.\n"
        "Subscription total since 2026-09-01: EUR6.17 of the EUR40 student budget.\n",
    )
    hits = private_names.check_wording(doc)
    assert [h.line for h in hits] == [1, 2]


def test_cv_is_not_denylisted_real_feature_name(tmp_path: Path) -> None:
    """`CV` is the product's own document-generation/upload feature name (17-cv-upload,
    the MR-03/MR-04 attack rows) -- a real technical term, never a personal-CV reveal."""
    doc = _write(
        tmp_path / "doc.md",
        "An undetected hidden instruction in an uploaded CV manipulates the generated"
        " output via a second input channel.\n",
    )
    assert private_names.check_wording(doc) == []


def test_university_is_not_denylisted_real_deployment_profile(tmp_path: Path) -> None:
    """`university` names a real deployment-profile/customer type (the university install
    target, the uni-golden eval set) -- not a reveal of where the author studied."""
    doc = _write(
        tmp_path / "doc.md",
        "Private, synthetic university golden eval set; blocking only for the"
        " university install.\n",
    )
    assert private_names.check_wording(doc) == []


def test_student_as_a_target_user_or_data_type_is_not_denylisted(tmp_path: Path) -> None:
    """Bare `student` keeps two legitimate current uses passing: the PRD's target-user
    persona, and a university install's own data-domain description."""
    doc = _write(
        tmp_path / "doc.md",
        "Students / juniors learning the OWASP Top 10.\n"
        "Synthetic data only, never real student/staff records.\n",
    )
    assert private_names.check_wording(doc) == []


def test_denylist_hits_fail_the_same_step_as_private_names(tmp_path: Path) -> None:
    """The denylist is folded into the existing `private-names` step/exit code, not a
    separate gate step."""
    doc = _write(tmp_path / "doc.md", "A portfolio project for recruiters.\n")
    assert private_names.main([str(doc)]) == 1


def test_repo_itself_passes_after_the_neutrality_pass() -> None:
    """The real, tracked README/docs tree has no denylisted wording left (T15.10.4 sweep)."""
    repo_root = Path(__file__).resolve().parents[2]
    assert private_names.main(["--root", str(repo_root)]) == 0
