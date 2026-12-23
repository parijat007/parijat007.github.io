"""Supersede of a held editorial attempt: allowed only with a reason and an authorizer, never after staging."""
import json

import pytest

from digest import adopt

HELD = {"slug": "2026-W50-ap-002", "day": "2026-12-14", "editorial_sha256": "a" * 64, "staged": False,
        "review": {"reviewer": "gemini", "score": 80}}
NEW = "b" * 64


def test_same_text_is_never_a_supersede():
    assert adopt.supersede_problem(HELD, "a" * 64, None, None) is None


def test_no_prior_attempt_needs_no_supersede():
    assert adopt.supersede_problem(None, NEW, None, None) is None


def test_held_attempt_refused_without_reason_or_authorizer():
    assert "needs --supersede" in adopt.supersede_problem(HELD, NEW, None, "Parijat")
    assert "needs --supersede" in adopt.supersede_problem(HELD, NEW, "fix E2", "  ")


def test_held_attempt_allowed_with_reason_and_authorizer():
    assert adopt.supersede_problem(HELD, NEW, "E2 states the patched version", "Parijat") is None


def test_staged_attempt_cannot_be_superseded_even_with_reason():
    staged = {**HELD, "staged": True}
    assert "already staged" in adopt.supersede_problem(staged, NEW, "fix", "Parijat")


def test_archive_keeps_held_record_and_adds_supersede_details(tmp_path):
    path = adopt.archive_held(tmp_path, HELD, NEW, " E2 states the patched version ", "Parijat",
                              "2026-12-14T16:00:00+00:00")
    kept = json.loads(path.read_text())
    assert path.name == f"stage.superseded-{'a' * 12}.json"
    assert {k: kept[k] for k in HELD} == HELD  # the held record is unchanged
    assert kept["superseded_by_sha256"] == NEW
    assert kept["supersede_reason"] == "E2 states the patched version"
    assert kept["authorized_by"] == "Parijat"


def test_archive_refuses_to_overwrite(tmp_path):
    adopt.archive_held(tmp_path, HELD, NEW, "fix", "Parijat", "t")
    with pytest.raises(SystemExit):
        adopt.archive_held(tmp_path, HELD, NEW, "fix", "Parijat", "t")
