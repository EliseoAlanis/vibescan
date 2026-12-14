"""Puntaje de la Fase 2 contra el lab, a partir de herramientas-instancias.jsonl de un escaneo.

No hace pedidos: solo cruza archivos. Una instancia cuenta para un endpoint (o caso) si coincide
la ruta y el CWE. Uso, desde scanner/:

    py lab/puntaje_fase2.py vulnerableapp scan-output/<carpeta>
    py lab/puntaje_fase2.py benchmark scan-output/<carpeta> <expectedresults-1.2.csv> <carpeta-00> [...]

El CSV de Benchmark no está en el repo: se copia del contenedor con
`docker cp vibescan-lab-benchmark-1:/owasp/BenchmarkJava/expectedresults-1.2.csv <destino>`.
"""
from __future__ import annotations

import collections
import csv
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

AQUI = Path(__file__).resolve().parent


def instancias(carpeta: Path) -> list[dict]:
    with open(carpeta / "herramientas-instancias.jsonl", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _ruta(url: str) -> str:
    return urlsplit(url.split("?")[0]).path.rstrip("/")


def vulnerableapp(carpeta: Path) -> None:
    esperado = json.loads((AQUI / "esperado-fase2" / "vulnerableapp-dast.json").read_text(encoding="utf-8"))
    por_ruta: dict[str, list[dict]] = collections.defaultdict(list)
    for row in instancias(carpeta):
        por_ruta[_ruta(row["url"])].append(row)
    modulos: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for ep in esperado:
        ruta = _ruta(ep["url"])
        modulo = ruta.split("/")[2]
        cwes = {str(c) for c in ep["cweIds"]}
        hits = por_ruta.get(ruta, [])
        con_cwe = any(r.get("cwe") in cwes for r in hits)
        c = modulos[modulo]
        c[ep["variant"]] += 1
        if con_cwe:
            c["VP" if ep["variant"] == "UNSECURE" else "FP"] += 1
        elif hits and ep["variant"] == "UNSECURE":
            c["otra_alerta"] += 1  # ZAP vio algo en esa ruta, pero no la falla esperada
    total = collections.Counter()
    print(f"{'Módulo':34} UNSECURE  VP  | SECURE  FP | otra alerta")
    for modulo, c in sorted(modulos.items()):
        total.update(c)
        print(f"{modulo:34} {c['UNSECURE']:8} {c['VP']:3}  | {c['SECURE']:6} {c['FP']:3} | {c['otra_alerta']}")
    print(f"{'TOTAL':34} {total['UNSECURE']:8} {total['VP']:3}  | {total['SECURE']:6} {total['FP']:3} | "
          f"{total['otra_alerta']}")
    reglas = collections.Counter((r["regla"], r.get("cwe")) for rows in por_ruta.values() for r in rows)
    print("\nInstancias por regla (regla, CWE):", dict(reglas.most_common()))


def benchmark(carpeta: Path, csv_path: Path, carpetas: list[str]) -> None:
    casos = {}
    with open(csv_path, encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if row and not row[0].startswith("#"):
                casos[row[0]] = (row[1], row[2].strip() == "true", row[3].strip())
    marcados: dict[str, set[str]] = collections.defaultdict(set)  # caso -> CWEs reportados
    for row in instancias(carpeta):
        m = re.search(r"/(BenchmarkTest\d{5})", row["url"])
        if m:
            marcados[m.group(1)].add(row.get("cwe") or "")
    # La muestra: los casos que el índice pone en esas carpetas (BenchmarkTest de la categoría, en orden).
    print(f"{'Muestra':16} {'casos':>5} {'reales':>6} {'VP':>4} {'FP':>4} {'TPR':>6} {'FPR':>6} {'puntaje':>8}")
    for nombre in carpetas:
        categoria, n = nombre.rsplit("-", 1)
        ids = sorted(t for t, (cat, _, _) in casos.items() if cat == categoria)
        muestra = ids[int(n) * 80:(int(n) + 1) * 80]
        reales = [t for t in muestra if casos[t][1]]
        falsos = [t for t in muestra if not casos[t][1]]
        vp = sum(1 for t in reales if casos[t][2] in marcados.get(t, ()))
        fp = sum(1 for t in falsos if casos[t][2] in marcados.get(t, ()))
        tpr = vp / len(reales) if reales else 0.0
        fpr = fp / len(falsos) if falsos else 0.0
        print(f"{nombre:16} {len(muestra):5} {len(reales):6} {vp:4} {fp:4} {tpr:6.0%} {fpr:6.0%} {tpr - fpr:8.0%}")


if __name__ == "__main__":
    modo, carpeta = sys.argv[1], Path(sys.argv[2])
    if modo == "vulnerableapp":
        vulnerableapp(carpeta)
    elif modo == "benchmark":
        benchmark(carpeta, Path(sys.argv[3]), sys.argv[4:])
    else:
        sys.exit("modo: vulnerableapp o benchmark")
