"""
gerar_chaves_falcon_xmss.py — Gera as chaves de teste de Falcon-512 e XMSS.

Separado de `gerar_chaves.py` de propósito: aquele script regenera as chaves
de HMAC, Ed25519 e ML-DSA-44 e reescreve `chaves_para_placa.h`, preservando
os arrays de Falcon/XMSS. Este script só mexe em Falcon-512 e XMSS (para uma
geração completa, rode `gerar_chaves.py` e depois este com `--forcar`):

  - keys/falcon512_privada.bin (1281 B) e falcon512_publica.bin (897 B)
  - keys/xmss_privada.bin (136 B, contém o índice da próxima assinatura) e
    xmss_publica.bin (68 B)
  - atualiza (ou acrescenta) FALCON512_CHAVE_PUBLICA e XMSS_CHAVE_PUBLICA em
    keys/chaves_para_placa.h, sem tocar nos outros arrays
  - regenera firmware/esp32_autenticador_mqtt/auth_keys.h
    (gerar_auth_keys_firmware.py)

Não sobrescreve uma chave existente sem `--forcar`. Para o XMSS isso importa:
gerar outra chave exige regravar a chave pública no ESP32. O diário de índices
(keys/xmss_indices_usados.log) é por impressão digital da chave, então uma
chave nova começa do índice 0 sem conflito com o histórico da anterior.

Requer as bibliotecas do host: refs_c/build_libs_host.sh

Uso:
    python3 gerar_chaves_falcon_xmss.py                 # gera os dois (se não existirem)
    python3 gerar_chaves_falcon_xmss.py --somente xmss
    python3 gerar_chaves_falcon_xmss.py --somente xmss --forcar
"""

from __future__ import annotations

import argparse
import os
import re
from pathlib import Path

import estado_xmss
import gerar_auth_keys_firmware
from refs_c.refs_ctypes import Falcon512

PASTA_CHAVES = Path(__file__).parent / "keys"
CABECALHO = PASTA_CHAVES / "chaves_para_placa.h"


def _para_array_c(nome: str, dados: bytes) -> str:
    valores = [f"0x{b:02X}" for b in dados]
    linhas = [", ".join(valores[i:i + 12]) for i in range(0, len(valores), 12)]
    corpo = ",\n  ".join(linhas)
    return f"const uint8_t {nome}[{len(dados)}] = {{\n  {corpo}\n}};\n"


def atualizar_cabecalho(nome: str, comentario: str, dados: bytes) -> None:
    """Substitui o array `nome` em chaves_para_placa.h, ou acrescenta no fim."""
    texto = CABECALHO.read_text(encoding="utf-8")
    bloco = f"// {comentario}\n{_para_array_c(nome, dados)}"
    padrao = re.compile(rf"// [^\n]*\n(const uint8_t {nome}\s*\[[^\]]*\]\s*=\s*\{{.*?\}};\n)", re.S)
    if padrao.search(texto):
        texto = padrao.sub(lambda _m: bloco, texto, count=1)
    else:
        texto = texto.rstrip("\n") + "\n\n" + bloco
    CABECALHO.write_text(texto, encoding="utf-8")


def _recusar_se_existir(caminho: Path, forcar: bool) -> None:
    if caminho.exists() and not forcar:
        raise SystemExit(
            f"{caminho} já existe. Use --forcar para gerar outra (e depois regrave o "
            "firmware com a chave pública nova)."
        )


def gerar_falcon(forcar: bool) -> None:
    privada = PASTA_CHAVES / "falcon512_privada.bin"
    publica = PASTA_CHAVES / "falcon512_publica.bin"
    _recusar_se_existir(privada, forcar)
    falcon = Falcon512()
    sk, pk = falcon.gerar_chaves()
    assert len(pk) == 897 and len(sk) == falcon.tam_sk
    antigo = os.umask(0o077)
    try:
        privada.write_bytes(sk)
        publica.write_bytes(pk)
    finally:
        os.umask(antigo)
    atualizar_cabecalho("FALCON512_CHAVE_PUBLICA",
                        "Falcon-512 — chave publica (a privada fica so no emissor)", pk)
    print(f"  falcon512_privada.bin ({len(sk)} B) -> fica SO no emissor")
    print(f"  falcon512_publica.bin ({len(pk)} B)  -> vai para a placa")


def gerar_xmss(forcar: bool) -> None:
    privada = PASTA_CHAVES / "xmss_privada.bin"
    publica = PASTA_CHAVES / "xmss_publica.bin"
    _recusar_se_existir(privada, forcar)
    print("  gerando par XMSS-SHA2_10_256 (altura 10; leva alguns segundos)...", flush=True)
    st = estado_xmss.gerar_par(privada, publica)
    pk = publica.read_bytes()
    assert len(pk) == 68
    atualizar_cabecalho("XMSS_CHAVE_PUBLICA",
                        "XMSS-SHA2_10_256 — chave publica com OID (a privada fica so no emissor)", pk)
    print(f"  xmss_privada.bin ({privada.stat().st_size} B) -> fica SO no emissor; "
          f"índice {st.proximo_indice}/{st.total}, impressão {st.impressao_digital}")
    print(f"  xmss_publica.bin ({len(pk)} B)  -> vai para a placa")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--somente", choices=("falcon512", "xmss"), default=None)
    ap.add_argument("--forcar", action="store_true", help="sobrescreve chave existente")
    a = ap.parse_args()

    PASTA_CHAVES.mkdir(parents=True, exist_ok=True)
    if not CABECALHO.exists():
        raise SystemExit(f"{CABECALHO} não existe (rode gerar_chaves.py antes).")
    print(f"Chaves em {PASTA_CHAVES}/")
    if a.somente in (None, "falcon512"):
        gerar_falcon(a.forcar)
    if a.somente in (None, "xmss"):
        gerar_xmss(a.forcar)
    gerar_auth_keys_firmware.main()


if __name__ == "__main__":
    main()
