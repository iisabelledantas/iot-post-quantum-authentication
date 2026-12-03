"""
gerar_chaves.py — Gera as chaves de teste para os três mecanismos.

Critério de conclusão da tarefa: "Entregar segredo HMAC e chaves públicas
para a placa." Este script gera:

  - HMAC-SHA-256: um segredo simétrico de 32 bytes (o mesmo segredo vai
    para o emissor e para o ESP32 — por isso ele é "entregue" à placa, não
    só gerado aqui).
  - Ed25519: um par de chaves. A chave PRIVADA fica só no emissor (nunca
    vai para o ESP32); a chave PÚBLICA é o que a placa recebe.
  - ML-DSA-44: idem — chave privada só no emissor, pública para o ESP32.

Bibliotecas usadas (ambas escolhidas por serem implementações de
referência independentes da que roda no ESP32 — importante para a
validação cruzada: se emissor e placa usam implementações diferentes e
ainda assim concordam, isso é evidência mais forte de que o protocolo está
certo, não só que os dois lados têm o mesmo bug):
  - Ed25519: `cryptography` (pyca/cryptography), biblioteca madura e
    amplamente auditada.
  - ML-DSA-44: `dilithium-py` (GiacomoPope/dilithium-py), implementação em
    Python puro da FIPS 204 — tamanhos conferidos nesta mesma tarefa:
    chave pública 1.312 bytes, chave privada 2.560 bytes, assinatura 2.420
    bytes, batendo com o que já foi validado no ESP32 (spike_mldsa).

As chaves são salvas em `keys/` (arquivos binários) e também reunidas em
`keys/chaves_para_placa.h`, um cabeçalho C pronto para colar no firmware
(Fase 4 do roteiro — provisionamento de chaves "hardcoded", decisão já
registrada como limitação consciente de escopo).

*** ATENCAO DE SEGURANCA (so para o escopo deste experimento) ***
Estas chaves sao de TESTE, geradas para o experimento academico. Nao as
reaproveite fora deste projeto, e nao commite keys/ num repositorio
publico se puder evitar (adicione ao .gitignore).

Uso:
    python3 gerar_chaves.py
"""

from __future__ import annotations

import os
import re
import secrets
from pathlib import Path

import gerar_auth_keys_firmware

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from dilithium_py.ml_dsa import ML_DSA_44

PASTA_CHAVES = Path(__file__).parent / "keys"
ARQUIVO_CHAVE_FIRMWARE = (
    Path(__file__).resolve().parent.parent
    / "firmware" / "esp32_autenticador_mqtt" / "auth_keys.h"
)


def gerar_segredo_hmac() -> bytes:
    """32 bytes aleatorios (recomendado: tamanho do bloco de saida do SHA-256)."""
    return secrets.token_bytes(32)


def gerar_par_ed25519() -> tuple[bytes, bytes]:
    """Retorna (chave_privada_32_bytes, chave_publica_32_bytes)."""
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sk_bytes = sk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pk_bytes = pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sk_bytes, pk_bytes


def gerar_par_mldsa44() -> tuple[bytes, bytes]:
    """Retorna (chave_publica_1312_bytes, chave_privada_2560_bytes) -- repare na ordem:
    a API do dilithium-py devolve (pk, sk), diferente do Ed25519 acima."""
    pk, sk = ML_DSA_44.keygen()
    assert len(pk) == 1312, f"tamanho de chave publica ML-DSA-44 inesperado: {len(pk)}"
    assert len(sk) == 2560, f"tamanho de chave privada ML-DSA-44 inesperado: {len(sk)}"
    return pk, sk


def _para_array_c(nome: str, dados: bytes) -> str:
    # Quebra por byte para não cortar um literal no meio e gerar vírgulas duplas.
    valores = [f"0x{b:02X}" for b in dados]
    linhas = [", ".join(valores[i:i + 12]) for i in range(0, len(valores), 12)]
    corpo = ",\n  ".join(linhas)
    return f"const uint8_t {nome}[{len(dados)}] = {{\n  {corpo}\n}};\n"


def main() -> None:
    PASTA_CHAVES.mkdir(parents=True, exist_ok=True)
    antigo_umask = os.umask(0o077)  # arquivos de chave nascem com permissao restrita
    try:
        hmac_segredo = gerar_segredo_hmac()
        ed25519_sk, ed25519_pk = gerar_par_ed25519()
        mldsa_pk, mldsa_sk = gerar_par_mldsa44()

        (PASTA_CHAVES / "hmac_segredo.bin").write_bytes(hmac_segredo)
        (PASTA_CHAVES / "ed25519_privada.bin").write_bytes(ed25519_sk)
        (PASTA_CHAVES / "ed25519_publica.bin").write_bytes(ed25519_pk)
        (PASTA_CHAVES / "mldsa44_privada.bin").write_bytes(mldsa_sk)
        (PASTA_CHAVES / "mldsa44_publica.bin").write_bytes(mldsa_pk)
    finally:
        os.umask(antigo_umask)

    # Preserva as chaves públicas Falcon-512/XMSS (geradas por
    # gerar_chaves_falcon_xmss.py), que este script não regenera. Antes
    # elas sumiam do cabeçalho a cada execução.
    preservados = ""
    cabecalho_antigo = PASTA_CHAVES / "chaves_para_placa.h"
    if cabecalho_antigo.exists():
        texto_antigo = cabecalho_antigo.read_text(encoding="utf-8")
        for nome in ("FALCON512_CHAVE_PUBLICA", "XMSS_CHAVE_PUBLICA"):
            m = re.search(rf"(// [^\n]*\n)?const uint8_t {nome}\s*\[[^\]]*\]\s*=\s*\{{.*?\}};\n",
                          texto_antigo, re.S)
            if m:
                preservados += "\n" + m.group(0)

    cabecalho = (
        "// chaves_para_placa.h — GERADO POR gerar_chaves.py, NAO EDITAR A MAO.\n"
        "//\n"
        "// Chaves de TESTE para o experimento. Cole o array do mecanismo que\n"
        "// estiver testando no verificador correspondente do firmware (Fase 4).\n"
        "// A chave PRIVADA de Ed25519/ML-DSA-44 fica so no emissor -- NAO aparece\n"
        "// aqui de proposito.\n"
        "#pragma once\n"
        "#include <stdint.h>\n\n"
        f"// HMAC-SHA-256 — segredo simetrico (emissor e placa usam o MESMO)\n"
        f"{_para_array_c('HMAC_SEGREDO', hmac_segredo)}\n"
        f"// Ed25519 — chave publica (a privada fica so no emissor)\n"
        f"{_para_array_c('ED25519_CHAVE_PUBLICA', ed25519_pk)}\n"
        f"// ML-DSA-44 — chave publica (a privada fica so no emissor)\n"
        f"{_para_array_c('MLDSA44_CHAVE_PUBLICA', mldsa_pk)}"
        f"{preservados}"
    )
    (PASTA_CHAVES / "chaves_para_placa.h").write_text(cabecalho, encoding="utf-8")

    # auth_keys.h sai sempre do gerador oficial, a partir de
    # chaves_para_placa.h, com todos os arrays protegidos por MECANISMO_AUTH.
    # Antes este script gravava um auth_keys.h só com HMAC, o que quebrava
    # as builds dos outros mecanismos.
    gerar_auth_keys_firmware.main()

    print(f"Chaves geradas em: {PASTA_CHAVES}/")
    print(f"  hmac_segredo.bin          ({len(hmac_segredo)} bytes)  -> vai para o emissor E para a placa")
    print(f"  ed25519_privada.bin       ({len(ed25519_sk)} bytes)   -> fica SO no emissor")
    print(f"  ed25519_publica.bin       ({len(ed25519_pk)} bytes)   -> vai para a placa")
    print(f"  mldsa44_privada.bin       ({len(mldsa_sk)} bytes)  -> fica SO no emissor")
    print(f"  mldsa44_publica.bin       ({len(mldsa_pk)} bytes)   -> vai para a placa")
    print(f"  chaves_para_placa.h                   -> fonte de {ARQUIVO_CHAVE_FIRMWARE.name}")
    if preservados:
        print("  (chaves públicas Falcon-512/XMSS preservadas; elas não foram regeneradas)")
    print("ATENÇÃO: as chaves HMAC/Ed25519/ML-DSA-44 mudaram -- regrave o firmware.")


if __name__ == "__main__":
    main()
