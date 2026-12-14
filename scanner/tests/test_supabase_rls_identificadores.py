"""RLS de Supabase: el SQL del arreglo usa identificadores válidos y citados cuando hace falta (pa-6)."""
from types import SimpleNamespace

from vibescan.checks.supabase_rls import GENERIC_OWNER_COL, SupabaseRlsCheck, _owner_cols
from vibescan.pruebas import Identity

UID_A = "11111111-1111-4111-8111-111111111111"
A = Identity("A", "usuario A", uid=UID_A, email="usuario-a@prueba.test")
B = Identity("B", "usuario B", uid="22222222-2222-4222-8222-222222222222", email="b@prueba.test")


def test_camelcase_owner_column_is_quoted_in_fix():
    f = SupabaseRlsCheck._anon_finding("notas", ["userId"], "GET x", "e")
    assert '"userId"' in f.fix, f.fix
    assert '"userId"' in f.prompt, f.prompt


def test_camelcase_owner_column_is_quoted_in_cross_user_fix():
    f = SupabaseRlsCheck._cross_user_finding("notas", ["ownerId"], "GET x", "e")
    assert '= "ownerId"' in f.fix and '"ownerId"' in f.prompt, (f.fix, f.prompt)


def test_camelcase_table_is_quoted_in_fix_and_prompt():
    f = SupabaseRlsCheck._anon_finding("userNotes", ["user_id"], "GET x", "e")
    assert 'public."userNotes"' in f.fix and "public.userNotes" not in f.fix, f.fix
    assert '"userNotes"' in f.prompt, f.prompt
    g = SupabaseRlsCheck._cross_user_finding("userNotes", ["user_id"], "GET x", "e")
    assert '"userNotes"' in g.prompt, g.prompt


def test_snake_case_names_stay_unquoted():
    f = SupabaseRlsCheck._anon_finding("notas", ["user_id"], "GET x", "e")
    assert "public.notas " in f.fix and "= user_id)" in f.fix and '"user_id"' not in f.fix, f.fix


def test_owner_columns_from_the_server_are_filtered():
    rows = [{'x"); drop table notas; --': UID_A, "otra col": UID_A, "userId": UID_A}]
    assert _owner_cols(rows, [A, B]) == ["userId"]


def test_only_invalid_owner_columns_fall_back_to_the_generic_text():
    rows = [{'x"); drop table notas; --': UID_A}]
    cols = _owner_cols(rows, [A, B])
    assert cols == []
    f = SupabaseRlsCheck._anon_finding("notas", cols, "GET x", "e")
    assert GENERIC_OWNER_COL in f.fix and "drop table" not in f.fix


def test_openapi_redirect_is_noted_in_discovery():
    s = SimpleNamespace(openapi=lambda: None, openapi_note="El listado de la API respondió con una redirección "
                                                           "(HTTP 302), que no se sigue.",
                        config=SimpleNamespace(tables=("notas",), public_tables=(), idor=()))
    notes = []
    ctx = SimpleNamespace(add_note=notes.append, snapshot=SimpleNamespace(resources=[]))
    assert SupabaseRlsCheck()._discover(ctx, s) == ["notas"]
    assert any("redirección" in n for n in notes), notes
