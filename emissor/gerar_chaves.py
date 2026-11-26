from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from dilithium_py.ml_dsa import ML_DSA_44

PASTA_CHAVES = Path(__file__).parent / "keys"
ARQUIVO_CHAVE_FIRMWARE = (
    Path(__file__).resolve().parent.parent
    / "firmware" / "fase1_mqtt_tls_test" / "auth_keys.h"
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
    )
    (PASTA_CHAVES / "chaves_para_placa.h").write_text(cabecalho, encoding="utf-8")

    cabecalho_firmware = (
        "// GERADO POR emissor/gerar_chaves.py — chave de teste HMAC para o ESP32.\n"
        "#pragma once\n#include <stdint.h>\n\n"
        f"{_para_array_c('HMAC_SEGREDO', hmac_segredo)}"
    )
    ARQUIVO_CHAVE_FIRMWARE.write_text(cabecalho_firmware, encoding="utf-8")

    print(f"Chaves geradas em: {PASTA_CHAVES}/")
    print(f"  hmac_segredo.bin          ({len(hmac_segredo)} bytes)  -> vai para o emissor E para a placa")
    print(f"  ed25519_privada.bin       ({len(ed25519_sk)} bytes)   -> fica SO no emissor")
    print(f"  ed25519_publica.bin       ({len(ed25519_pk)} bytes)   -> vai para a placa")
    print(f"  mldsa44_privada.bin       ({len(mldsa_sk)} bytes)  -> fica SO no emissor")
    print(f"  mldsa44_publica.bin       ({len(mldsa_pk)} bytes)   -> vai para a placa")
    print(f"  chaves_para_placa.h                   -> colar no firmware (Fase 4)")
    print(f"  {ARQUIVO_CHAVE_FIRMWARE} -> chave HMAC do sketch MQTT/TLS")


if __name__ == "__main__":
    main()
