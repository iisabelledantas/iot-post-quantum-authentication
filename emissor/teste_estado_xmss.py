"""
teste_estado_xmss.py — Verifica que o emissor nunca reutiliza um índice XMSS.

Roda numa pasta temporária, com uma chave XMSS-SHA2_10_256 descartável (não
toca em keys/). Cada assinatura emitida é verificada com a chave pública, e o
índice é lido dos 4 primeiros bytes da própria assinatura.

Cenários:
  1. sequencial          — 5 assinaturas no mesmo processo: índices 0..4
  2. reinicio            — processos NOVOS continuam do índice salvo
  3. queda_apos_reserva  — processo morre (os._exit) depois de gravar i+1 e
                           antes de assinar: i é perdido, nunca reutilizado
  4. kill_9              — processo assinando em laço é morto com SIGKILL
                           em momento arbitrário: nada se repete depois
  5. concorrencia        — 4 processos assinando ao mesmo tempo: sem repetição
  6. rollback            — chave restaurada de cópia antiga: assinatura RECUSADA
  7. caminho_inseguro    — carregar_chave_privada("xmss") falha alto
  8. esgotamento         — o índice 1022 assina; o 1023 é recusado (o
                           xmss-reference gera assinatura inválida na última folha)

Uso: python3 teste_estado_xmss.py
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI))

import estado_xmss  # noqa: E402
from mecanismos import MECANISMOS, carregar_chave_privada  # noqa: E402
from refs_c.refs_ctypes import XMSS  # noqa: E402

emitidas: list[tuple[int, bytes, bytes]] = []  # (índice, mensagem, assinatura)


def _idx(sig: bytes) -> int:
    return int.from_bytes(sig[:4], "big")


def _msg(rotulo: str, n: int) -> bytes:
    return f"{rotulo}-{n}".encode()


def _filho(codigo: str, *args: str, espera: bool = True) -> subprocess.Popen | subprocess.CompletedProcess:
    cmd = [sys.executable, "-c", textwrap.dedent(codigo), *args]
    env = {**os.environ, "PYTHONPATH": str(AQUI)}
    if espera:
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
    return subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


# Processo filho: assina N mensagens e imprime "IDX <i> <msg> <sig_hex>" a cada uma.
CODIGO_ASSINAR = """
    import sys
    from pathlib import Path
    import estado_xmss
    chave, rotulo, n = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    for k in range(n):
        m = f"{rotulo}-{k}".encode()
        s = estado_xmss.assinar_persistindo(chave, m)
        print("IDX", int.from_bytes(s[:4], "big"), m.decode(), s.hex(), flush=True)
"""

CODIGO_QUEDA = """
    import os, sys
    from pathlib import Path
    import estado_xmss
    estado_xmss.assinar_persistindo(Path(sys.argv[1]), b"nunca-assinada",
                                    _apos_reservar=lambda: os._exit(97))
"""


def _coletar_saida(texto: str) -> list[tuple[int, bytes, bytes]]:
    out = []
    for linha in texto.splitlines():
        p = linha.split()
        if len(p) == 4 and p[0] == "IDX":
            out.append((int(p[1]), p[2].encode(), bytes.fromhex(p[3])))
    return out


def main() -> None:
    xmss = XMSS(estado_xmss.NOME_PARAMETRO)
    pasta = Path(tempfile.mkdtemp(prefix="teste_xmss_"))
    chave, pub = pasta / "xmss_privada.bin", pasta / "xmss_publica.bin"
    falhas: list[str] = []

    def checar(cond: bool, nome: str, detalhe: str = "") -> None:
        print(f"  {'OK   ' if cond else 'FALHA'} {nome}{(' — ' + detalhe) if detalhe else ''}")
        if not cond:
            falhas.append(nome)

    try:
        t0 = time.monotonic()
        st = estado_xmss.gerar_par(chave, pub)
        pk = pub.read_bytes()
        print(f"chave de teste em {pasta} (impressão {st.impressao_digital}, "
              f"{st.total} índices; keygen {time.monotonic() - t0:.1f}s no PC)")

        print("1. sequencial")
        idx_seq = []
        for k in range(5):
            m = _msg("seq", k)
            s = estado_xmss.assinar_persistindo(chave, m)
            emitidas.append((_idx(s), m, s))
            idx_seq.append(_idx(s))
        checar(idx_seq == [0, 1, 2, 3, 4], "índices 0..4", str(idx_seq))
        checar(estado_xmss.status(chave).proximo_indice == 5, "disco aponta 5")

        print("2. reinicio (processos novos)")
        for rodada, n in (("rein-a", 2), ("rein-b", 1)):
            r = _filho(CODIGO_ASSINAR, str(chave), rodada, str(n))
            checar(r.returncode == 0, f"processo {rodada} terminou", r.stderr.strip()[-200:])
            emitidas.extend(_coletar_saida(r.stdout))
        checar([e[0] for e in emitidas[5:]] == [5, 6, 7], "continuou em 5,6,7",
               str([e[0] for e in emitidas[5:]]))

        print("3. queda_apos_reserva")
        r = _filho(CODIGO_QUEDA, str(chave))
        checar(r.returncode == 97, "processo morreu após reservar", f"exit={r.returncode}")
        checar(estado_xmss.status(chave).proximo_indice == 9, "índice 8 consumido no disco")
        m = _msg("pos-queda", 0)
        s = estado_xmss.assinar_persistindo(chave, m)
        emitidas.append((_idx(s), m, s))
        checar(_idx(s) == 9, "próxima assinatura usa 9 (8 perdido, não reutilizado)", f"idx={_idx(s)}")

        print("4. kill_9")
        p = _filho(CODIGO_ASSINAR, str(chave), "kill", "1000", espera=False)
        # espera a 1ª assinatura aparecer e mata no meio da 2ª/3ª
        linhas = []
        while len(linhas) < 2:
            linha = p.stdout.readline()
            if not linha:
                break
            linhas.append(linha)
        time.sleep(1.3)
        p.send_signal(signal.SIGKILL)
        resto, _ = p.communicate()
        antes_kill = _coletar_saida("".join(linhas) + resto)
        emitidas.extend(antes_kill)
        checar(p.returncode == -signal.SIGKILL, "processo morto com SIGKILL",
               f"{len(antes_kill)} assinaturas emitidas antes")
        m = _msg("pos-kill", 0)
        s = estado_xmss.assinar_persistindo(chave, m)
        emitidas.append((_idx(s), m, s))
        checar(_idx(s) > max(e[0] for e in antes_kill), "índice após kill é maior que todos os emitidos",
               f"idx={_idx(s)}")

        print("5. concorrencia (4 processos x 3 assinaturas)")
        procs = [_filho(CODIGO_ASSINAR, str(chave), f"conc{j}", "3", espera=False) for j in range(4)]
        conc = []
        for pr in procs:
            out, err = pr.communicate(timeout=600)
            checar(pr.returncode == 0, f"processo pid={pr.pid}", err.strip()[-200:])
            conc.extend(_coletar_saida(out))
        emitidas.extend(conc)
        checar(len(conc) == 12 and len({e[0] for e in conc}) == 12, "12 índices distintos",
               str(sorted(e[0] for e in conc)))

        print("6. rollback")
        copia_antiga = chave.read_bytes()
        m = _msg("antes-rollback", 0)
        s = estado_xmss.assinar_persistindo(chave, m)
        emitidas.append((_idx(s), m, s))
        atual = chave.read_bytes()
        chave.write_bytes(copia_antiga)  # simula restauração de backup
        try:
            estado_xmss.assinar_persistindo(chave, b"nao-deve-assinar")
            checar(False, "assinatura recusada com chave antiga")
        except estado_xmss.ErroEstadoXMSS as e:
            checar(True, "assinatura recusada com chave antiga", str(e)[:90] + "...")
        chave.write_bytes(atual)

        print("7. caminho_inseguro")
        try:
            carregar_chave_privada(pasta, MECANISMOS["xmss"])
            checar(False, "carregar_chave_privada recusa xmss")
        except RuntimeError:
            checar(True, "carregar_chave_privada recusa xmss")

        print("8. esgotamento")
        # O xmss-reference produz assinatura inválida no último índice
        # (2^h - 1); estado_xmss usa só 0..2^h - 2.
        ultimo = st.utilizaveis - 1
        sk = bytearray(chave.read_bytes())
        sk[4:8] = ultimo.to_bytes(4, "big")  # avança (nunca recua) para o último índice utilizável
        chave.write_bytes(bytes(sk))
        m = _msg("ultimo", 0)
        s = estado_xmss.assinar_persistindo(chave, m)
        emitidas.append((_idx(s), m, s))
        checar(_idx(s) == ultimo, f"índice {ultimo} assinou")
        try:
            estado_xmss.assinar_persistindo(chave, b"alem-do-fim")
            checar(False, f"índice {ultimo + 1} recusado")
        except estado_xmss.ChaveXMSSEsgotada:
            checar(True, f"índice {ultimo + 1} recusado (ChaveXMSSEsgotada)")
        checar(estado_xmss.status(chave).restantes == 0, "status: 0 restantes")

        print("Verificação global")
        indices = [e[0] for e in emitidas]
        checar(len(indices) == len(set(indices)), "nenhum índice repetido entre TODAS as assinaturas",
               f"{len(indices)} assinaturas")
        validas = sum(xmss.verificar(pk, m, s) == 0 for _, m, s in emitidas)
        checar(validas == len(emitidas), "todas verificam com a chave pública", f"{validas}/{len(emitidas)}")
        diario = estado_xmss.maior_indice_reservado(chave, st.impressao_digital)
        checar(diario == st.utilizaveis - 1, "diário registra até o último índice", f"maior={diario}")
    finally:
        shutil.rmtree(pasta, ignore_errors=True)

    if falhas:
        raise SystemExit(f"\nTESTE FALHOU: {falhas}")
    print("\nTESTE PASSOU: nenhum índice XMSS reutilizado em nenhum cenário.")


if __name__ == "__main__":
    main()
