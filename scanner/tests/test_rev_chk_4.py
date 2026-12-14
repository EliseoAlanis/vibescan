"""Regresión de chk-4 (revisión de código del 2026-12-10)."""
from vibescan.checks.secrets import _words, find_secrets

def test_words_camelcase():
    assert _words("dbPassword") == {"db", "password"}

def test_camelcase_sdk_constant_not_secret():
    hits = find_secrets('passwordDoesNotMeetRequirements:"password-does-not-meet-requirements",')
    assert [h.kind.rule_id for h in hits] == []
