"""
corrigir_chaves_assimetricas.py — Corrige uma inconsistência encontrada no
repositório: as chaves PRIVADAS de Ed25519/ML-DSA-44 em `keys/*.bin` não
batem com as chaves PÚBLICAS já commitadas em `keys/chaves_para_placa.h`
(a prova: assinar com a privada do .bin e verificar com a pública do .h
falha para os dois mecanismos).

Isso teria quebrado silenciosamente a verificação no firmware: o ESP32
usaria uma chave pública e o emissor assinaria com uma chave privada de
outro par, então toda assinatura legítima seria rejeitada como se fosse
inválida — um bug sutil, do tipo que o próprio roteiro de implementação
avisa na Fase 4 ("garantir que emissor e verificador usem exatamente a
mesma chave... é fonte comum de bugs sutis").

O que este script faz, e o que NÃO faz:
  - Gera um par Ed25519 e um par ML-DSA-44 NOVOS (únicos, consistentes
    entre si).
  - Sobrescreve keys/ed25519_privada.bin, ed25519_publica.bin,
    mldsa44_privada.bin, mldsa44_publica.bin.
  - Reescreve keys/chaves_para_placa.h, mas preserva o array
    HMAC_SEGREDO BYTE A BYTE como já estava -- esse segredo já foi
    validado em hardware real (ver docs/evidencia_primeiro_e2e.md) e não
    deve mudar, para não invalidar essa evidência.
  - Também sincroniza keys/hmac_segredo.bin para o MESMO valor de
    HMAC_SEGREDO já em uso (ele estava com um valor antigo e diferente,
    usado só pela trilha legada/simulada -- dispositivo_simulado.py,
    mqtt_emissor.py -- não pelo firmware real; sincronizar não quebra
    nada e evita uma segunda fonte de inconsistência).

Uso:
    python3 corrigir_chaves_assimetricas.py
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_44

PASTA_KEYS = Path(__file__).parent / "keys"
CABECALHO = PASTA_KEYS / "chaves_para_placa.h"


def _ler_array_c(nome: str, texto: str) -> bytes:
    m = re.search(rf"{nome}\s*\[[^\]]+\]\s*=\s*\{{(.*?)\}}", texto, re.S)
    if m is None:
        raise ValueError(f"array {nome} nao encontrado em {CABECALHO}")
    valores = re.findall(r"0x([0-9A-Fa-f]{2})", m.group(1))
    return bytes(int(v, 16) for v in valores)


def _para_array_c(nome: str, dados: bytes) -> str:
    valores = ", ".join(f"0x{b:02X}" for b in dados)
    partes = [valores[i : i + 12 * 6] for i in range(0, len(valores), 12 * 6)]
    corpo = ",\n  ".join(partes)
    return f"const uint8_t {nome}[{len(dados)}] = {{\n  {corpo}\n}};\n"


def main() -> None:
    texto_atual = CABECALHO.read_text(encoding="utf-8")
    hmac_segredo_atual = _ler_array_c("HMAC_SEGREDO", texto_atual)
    assert len(hmac_segredo_atual) == 32, "HMAC_SEGREDO deveria ter 32 bytes"

    print(f"Preservando HMAC_SEGREDO já validado em hardware: {hmac_segredo_atual.hex()}")

    antigo_umask = os.umask(0o077)
    try:
        # --- Ed25519: par novo, consistente ---
        ed_sk_obj = Ed25519PrivateKey.generate()
        ed_sk = ed_sk_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        ed_pk = ed_sk_obj.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        assert len(ed_sk) == 32 and len(ed_pk) == 32

        # --- ML-DSA-44: par novo, consistente ---
        mldsa_pk, mldsa_sk = ML_DSA_44.keygen()
        assert len(mldsa_pk) == 1312 and len(mldsa_sk) == 2560

        (PASTA_KEYS / "ed25519_privada.bin").write_bytes(ed_sk)
        (PASTA_KEYS / "ed25519_publica.bin").write_bytes(ed_pk)
        (PASTA_KEYS / "mldsa44_privada.bin").write_bytes(mldsa_sk)
        (PASTA_KEYS / "mldsa44_publica.bin").write_bytes(mldsa_pk)
        (PASTA_KEYS / "hmac_segredo.bin").write_bytes(hmac_segredo_atual)
    finally:
        os.umask(antigo_umask)

    cabecalho_novo = (
        "// chaves_para_placa.h — GERADO/CORRIGIDO POR corrigir_chaves_assimetricas.py.\n"
        "// NAO EDITAR A MAO.\n"
        "//\n"
        "// HMAC_SEGREDO preservado do arquivo anterior (já validado em hardware\n"
        "// real, ver docs/evidencia_primeiro_e2e.md). ED25519_CHAVE_PUBLICA e\n"
        "// MLDSA44_CHAVE_PUBLICA foram REGENERADAS nesta correção -- as chaves\n"
        "// privadas correspondentes (ed25519_privada.bin, mldsa44_privada.bin)\n"
        "// foram atualizadas juntas, no mesmo processo, para ficarem consistentes.\n"
        "#pragma once\n"
        "#include <stdint.h>\n\n"
        f"// HMAC-SHA-256 — segredo simetrico (emissor e placa usam o MESMO)\n"
        f"{_para_array_c('HMAC_SEGREDO', hmac_segredo_atual)}\n"
        f"// Ed25519 — chave publica (a privada fica so no emissor)\n"
        f"{_para_array_c('ED25519_CHAVE_PUBLICA', ed_pk)}\n"
        f"// ML-DSA-44 — chave publica (a privada fica so no emissor)\n"
        f"{_para_array_c('MLDSA44_CHAVE_PUBLICA', mldsa_pk)}"
    )
    CABECALHO.write_text(cabecalho_novo, encoding="utf-8")

    print(f"\nChaves assimétricas corrigidas em {PASTA_KEYS}/")
    print(f"  ed25519_privada.bin  ({len(ed_sk)} bytes) -> fica só no emissor")
    print(f"  ed25519_publica.bin  ({len(ed_pk)} bytes) -> vai para a placa")
    print(f"  mldsa44_privada.bin  ({len(mldsa_sk)} bytes) -> fica só no emissor")
    print(f"  mldsa44_publica.bin  ({len(mldsa_pk)} bytes) -> vai para a placa")
    print(f"  chaves_para_placa.h  -> HMAC preservado, Ed25519/ML-DSA-44 atualizados")
    print(f"  hmac_segredo.bin     -> sincronizado com o HMAC já em uso (trilha legada)")


if __name__ == "__main__":
    main()
