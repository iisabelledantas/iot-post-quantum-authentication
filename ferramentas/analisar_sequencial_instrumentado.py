#!/usr/bin/env python3
"""Análise da coleta sequencial complementar (firmware "recebimento-v1").

Uso:
    python3 ferramentas/analisar_sequencial_instrumentado.py <diretorio_sequencial> [--csv resumo.csv]

<diretorio_sequencial> é o ``emissor/dados/<sessao>/sequencial`` gerado por
``ferramentas/coleta_sequencial_instrumentada.sh`` (CSVs
``acumulo_<mecanismo>_sequencia_<ts>.csv``, um por rodada).

Por comando i (relógio do ESP32, µs, todos medidos no firmware):
  t_loop_i     = t_callback_i - recebimento_i      início da iteração de mqtt.loop()
  t_fim_i      = t_fim_ant_{i+1}                   fim do callback de i (vem nas métricas de i+1)
  serial_i     = serial_ant_{i+1}                  print [metricas] de i
  pubmet_i     = pub_metricas_ant_{i+1}            publish das métricas de i
  servico_i    = t_fim_i - t_loop_i                ocupação do laço pelo comando i
  ciclo_i      = t_loop_{i+1} - t_loop_i           período entre comandos consecutivos
  folga_i      = t_loop_{i+1} - t_fim_i            delay(10) + retorno ao loop (+ ociosidade)
  resto_i      = servico_i - (recebimento + ate_ack + serial + pubmet)

Separação ida/volta (relógios do PC e do ESP não sincronizados; o
deslocamento constante se cancela ao subtrair o mínimo da rodada):
  ida_i   = t_loop_i - publicado_i            (+ deslocamento desconhecido)
  volta_i = ack_pc_i - (t_callback_i + ate_ack_i)
  ida_exc_i   = ida_i - min(ida)              rede de ida acima do melhor caso
                                              + espera até o laço atender o comando
  volta_exc_i = volta_i - min(volta)          rede de volta acima do melhor caso
latencia_i = min(ida) + min(volta) + ida_exc_i + recebimento_i + ate_ack_i
+ volta_exc_i (identidade exata). A deriva entre os cristais (dezenas de ppm)
introduz no máximo poucos ms ao longo de uma rodada.

Utilização: rho = mediana(ciclo) / mediana(A), A = intervalo real entre
publicações do emissor.

Lindley com valores medidos: W_{i+1} = max(0, W_i + S_i - A_i), com
S_i = servico_i + 10 ms (delay do loop). Usa os intervalos do EMISSOR, logo
ignora o agrupamento de chegadas causado pela rede; é um limite inferior da
espera quando rho se aproxima de 1 (ver ida_exc).
"""
from __future__ import annotations

import argparse
import csv
import statistics as st
from collections import defaultdict
from pathlib import Path

ORDEM = ["hmac", "ed25519", "mldsa44", "falcon512", "xmss"]
DELAY_LOOP_MS = 10.0


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _med(xs):
    xs = [x for x in xs if x is not None]
    return st.median(xs) if xs else None


def _inclinacao(ys):
    pts = [(i, y) for i, y in enumerate(ys) if y is not None]
    if len(pts) < 2:
        return None
    mx = st.mean(p[0] for p in pts)
    my = st.mean(p[1] for p in pts)
    den = sum((x - mx) ** 2 for x, _ in pts)
    return sum((x - mx) * (y - my) for x, y in pts) / den


def analisar_rodada(linhas: list[dict]) -> dict:
    linhas = sorted(linhas, key=lambda l: int(l["sequencia"]))
    n = len(linhas)
    lat = [_f(l["latencia_ms"]) for l in linhas]
    pub = [_f(l["publicado_monotonic_s"]) for l in linhas]
    ack = [_f(l["ack_monotonic_s"]) for l in linhas]
    rec = [_f(l.get("recebimento_us")) for l in linhas]
    ate = [_f(l.get("processamento_ate_ack_us")) for l in linhas]
    tcb = [_f(l.get("t_callback_us")) for l in linhas]
    fim_ant = [_f(l.get("t_fim_ant_us")) for l in linhas]
    ser_ant = [_f(l.get("serial_ant_us")) for l in linhas]
    pm_ant = [_f(l.get("pub_metricas_ant_us")) for l in linhas]
    if all(v is None for v in rec):
        raise SystemExit("CSV sem campos de instrumentação (firmware anterior ao recebimento-v1?)")

    tloop = [c - r if c is not None and r is not None else None for c, r in zip(tcb, rec)]
    comp = defaultdict(list)
    S, A = [], []
    for i in range(n - 1):
        tl, tl2, tf = tloop[i], tloop[i + 1], fim_ant[i + 1]
        if None in (tl, tl2, tf, rec[i], ate[i], ser_ant[i + 1], pm_ant[i + 1]):
            S.append(None)
        else:
            serv = (tf - tl) / 1000
            comp["recebimento"].append(rec[i] / 1000)
            comp["ate_ack"].append(ate[i] / 1000)
            comp["serial"].append(ser_ant[i + 1] / 1000)
            comp["pub_metricas"].append(pm_ant[i + 1] / 1000)
            comp["resto"].append(serv - (rec[i] + ate[i] + ser_ant[i + 1] + pm_ant[i + 1]) / 1000)
            comp["servico"].append(serv)
            comp["folga"].append((tl2 - tf) / 1000)
            comp["ciclo"].append((tl2 - tl) / 1000)
            S.append(serv + DELAY_LOOP_MS)
        A.append((pub[i + 1] - pub[i]) * 1000 if pub[i] is not None and pub[i + 1] is not None else None)

    ida, volta = [], []
    for i in range(n):
        if None in (tloop[i], pub[i], ack[i], tcb[i], ate[i]):
            ida.append(None); volta.append(None)
        else:
            ida.append(tloop[i] / 1000 - pub[i] * 1000)
            volta.append(ack[i] * 1000 - (tcb[i] + ate[i]) / 1000)
    min_ida = min(x for x in ida if x is not None)
    min_volta = min(x for x in volta if x is not None)
    ida_exc = [x - min_ida if x is not None else None for x in ida]
    volta_exc = [x - min_volta if x is not None else None for x in volta]

    # Lindley: W_0 = 0; quando falta S_i, reinicia (não inventa serviço).
    W = [0.0]
    for s, a in zip(S, A):
        W.append(None if s is None or a is None or W[-1] is None else max(0.0, W[-1] + s - a))

    acks = [x for x in ack if x is not None]
    terco = max(1, n // 3)
    return {
        "n": n,
        "sem_resposta": sum(1 for l in linhas if l["resultado"] == "sem_resposta"),
        "lat_med": _med(lat),
        "lat_p1": _med(lat[:terco]),
        "lat_p3": _med(lat[-terco:]),
        "inclinacao": _inclinacao(lat),
        "s_ef": (acks[-1] - acks[0]) * 1000 / (len(acks) - 1) if len(acks) > 1 else None,
        **{k: _med(v) for k, v in comp.items()},
        "rho": (_med(comp["ciclo"]) / _med(A)) if comp["ciclo"] and _med(A) else None,
        "ida_exc_med": _med(ida_exc),
        "ida_exc_p3": _med(ida_exc[-terco:]),
        "volta_exc_med": _med(volta_exc),
        "volta_exc_p3": _med(volta_exc[-terco:]),
        "rede_min": min_ida + min_volta,
        "lindley_med": _med(W),
        "lindley_p3": _med(W[-terco:]),
    }


def _fmt(v, nd=1):
    return "—" if v is None else f"{v:.{nd}f}"


def _ms(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return "—"
    if len(vals) == 1:
        return _fmt(vals[0], 2)
    return f"{st.mean(vals):.2f} ± {st.stdev(vals):.2f}"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("diretorio", type=Path)
    ap.add_argument("--csv", type=Path, help="grava o resumo por rodada neste CSV")
    a = ap.parse_args()

    rodadas = defaultdict(list)
    for p in sorted(a.diretorio.glob("acumulo_*_sequencia_*.csv")):
        with p.open(encoding="utf-8") as f:
            linhas = list(csv.DictReader(f))
        if linhas:
            rodadas[linhas[0]["mecanismo"]].append((p.name, analisar_rodada(linhas)))
    if not rodadas:
        raise SystemExit(f"nenhum acumulo_*_sequencia_*.csv em {a.diretorio}")

    mecs = [m for m in ORDEM if m in rodadas] + sorted(set(rodadas) - set(ORDEM))
    campos = ["n", "sem_resposta", "lat_med", "lat_p1", "lat_p3", "inclinacao", "s_ef",
              "recebimento", "ate_ack", "serial", "pub_metricas", "resto", "servico", "folga", "ciclo",
              "rho", "ida_exc_med", "ida_exc_p3", "volta_exc_med", "volta_exc_p3", "rede_min",
              "lindley_med", "lindley_p3"]

    print("== Por rodada (ms; inclinação em ms/comando) ==")
    print("mecanismo  arquivo                                  " + " ".join(f"{c:>12}" for c in campos))
    for m in mecs:
        for nome, r in rodadas[m]:
            print(f"{m:10} {nome:40} " + " ".join(f"{_fmt(r.get(c), 2):>12}" for c in campos))

    print("\n== Decomposição do serviço no ESP32 (mediana por rodada; média ± dp entre rodadas, ms) ==")
    cab = ["recebimento", "ate_ack", "serial", "pub_metricas", "resto", "servico", "folga", "ciclo", "s_ef", "rho"]
    print(f"{'mecanismo':10} {'k':>2} " + " ".join(f"{c:>15}" for c in cab))
    for m in mecs:
        rs = [r for _, r in rodadas[m]]
        print(f"{m:10} {len(rs):>2} " + " ".join(f"{_ms([r.get(c) for r in rs]):>15}" for c in cab))

    print("\n== Latência, separação ida/volta e Lindley com serviço medido (média ± dp entre rodadas, ms) ==")
    cab = ["lat_med", "lat_p3", "inclinacao", "rede_min", "ida_exc_med", "ida_exc_p3",
           "volta_exc_med", "volta_exc_p3", "lindley_med", "lindley_p3"]
    print(f"{'mecanismo':10} {'k':>2} " + " ".join(f"{c:>15}" for c in cab))
    for m in mecs:
        rs = [r for _, r in rodadas[m]]
        print(f"{m:10} {len(rs):>2} " + " ".join(f"{_ms([r.get(c) for r in rs]):>15}" for c in cab))

    if a.csv:
        with a.csv.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["mecanismo", "arquivo", *campos])
            w.writeheader()
            for m in mecs:
                for nome, r in rodadas[m]:
                    w.writerow({"mecanismo": m, "arquivo": nome, **{c: r.get(c) for c in campos}})
        print(f"\nResumo por rodada gravado em {a.csv}")


if __name__ == "__main__":
    main()
