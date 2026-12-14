"""Chunks que el JS carga con import(): se listan como no analizados y NO se piden (sin red)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from vibescan.crawl import LAZY_REASON, MAX_LAZY_LISTED, collect, lazy_refs
from vibescan.http_client import FetchResult
from vibescan.target import Target

BASE = "https://example.test"
JS = BASE + "/assets/index-a.js"


@pytest.mark.parametrize("code,expected", [
    ('lazy(()=>import("./Dashboard-b.js"))', [BASE + "/assets/Dashboard-b.js"]),
    ("lazy(()=>import('./Dashboard-b.js'))", [BASE + "/assets/Dashboard-b.js"]),
    ("lazy(()=>import(`./Dashboard-b.js`))", [BASE + "/assets/Dashboard-b.js"]),  # minificador de Vite 8
    ('__vitePreload(()=>import("./S-1.js"),__vite__mapDeps([0,1]))', [BASE + "/assets/S-1.js"]),
    ('import("/assets/Admin-z.mjs")', [BASE + "/assets/Admin-z.mjs"]),
    ('import("../chunk-X.js")', [BASE + "/chunk-X.js"]),
    ("import(`./locales/${lang}.js`)", []),  # con interpolación no es una URL
    ('import("./a.js`)', []),  # comillas distintas a cada lado
    ("import(someVar)", []),
    ('import("./x.js?v=1")', []),
    ('import("chunk-bare.js")', []),  # sin ./ no es una ruta que el navegador resuelva
    ("__webpack_require__.e(42).then(r.bind(r,1234))", []),
    ('fetch("/.env"); const s = "/admin/panel.js"', []),  # un literal .js suelto no es un import()
])
def test_lazy_refs_only_literal_imports(code, expected):
    assert lazy_refs(JS, code) == expected


def _client(pages: dict[str, str]):
    target = Target("example.test", "https")
    asked: list[str] = []

    def get(path_or_url):
        url = path_or_url if path_or_url.startswith("http") else BASE + path_or_url
        asked.append(url)
        return FetchResult(url=url, status=200, body=pages[url].encode())

    return SimpleNamespace(get=get, in_scope=target.in_scope), asked


HTML = '<script type="module" src="/assets/index-a.js"></script><link rel="modulepreload" href="/assets/vendor-v.js">'


def test_collect_lists_lazy_chunks_without_requesting_them():
    code = ('const D=lazy(()=>import("./Dashboard-b.js"));const S=lazy(()=>import(`./Settings-c.js`));'
            'import(`./i18n/${l}.js`);import("./vendor-v.js");import("./Dashboard-b.js");import("//cdn.example.org/x.js")')
    client, asked = _client({BASE + "/": HTML, JS: code, BASE + "/assets/vendor-v.js": "export{}"})
    snap = collect(client)
    assert asked == [BASE + "/", JS, BASE + "/assets/vendor-v.js"]  # ningún pedido nuevo
    assert snap.skipped == [
        (BASE + "/assets/Dashboard-b.js", LAZY_REASON),
        (BASE + "/assets/Settings-c.js", LAZY_REASON),
        ("https://cdn.example.org/x.js", "otro host o esquema: fuera de alcance"),
    ]
    (note,) = snap.notes
    assert "2 archivo(s) JS con import()" in note


def test_no_lazy_chunks_no_note():
    client, asked = _client({BASE + "/": HTML, JS: "console.log(1)", BASE + "/assets/vendor-v.js": "export{}"})
    snap = collect(client)
    assert snap.skipped == [] and snap.notes == [] and len(asked) == 3


def test_lazy_list_is_capped_but_counted():
    code = ";".join(f'import("./c{i}.js")' for i in range(100))
    client, asked = _client({BASE + "/": HTML, JS: code, BASE + "/assets/vendor-v.js": "export{}"})
    snap = collect(client)
    assert len(asked) == 3
    assert len(snap.skipped) == MAX_LAZY_LISTED
    assert "100 archivo(s)" in snap.notes[0]
