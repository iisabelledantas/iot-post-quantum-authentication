"""
gerar_auth_keys_firmware.py — Gera firmware/esp32_autenticador_mqtt/auth_keys.h
a partir de keys/chaves_para_placa.h (fonte única de verdade).

Por que este script existe: a correção feita em
`corrigir_chaves_assimetricas.py` existiu porque `auth_keys.h` e
`chaves_para_placa.h` divergiram um dia (alguém regenerou um sem
regenerar o outro). Copiar os arrays manualmente entre os dois arquivos é
exatamente o tipo de passo manual que causa esse tipo de bug. Este script
elimina a cópia manual: sempre gera `auth_keys.h` programaticamente a
partir de `chaves_para_placa.h`, nunca o contrário.

Cada array fica protegido por `#if MECANISMO_AUTH == ...` para que só o
array do mecanismo realmente compilado nessa build entre no binário.

Rode sempre que `chaves_para_placa.h` mudar (ex.: depois de
`gerar_chaves.py` ou `corrigir_chaves_assimetricas.py`):

    python3 gerar_auth_keys_firmware.py
"""

from __future__ import annotations

import re
from pathlib import Path

PASTA_KEYS = Path(__file__).parent / "keys"
CABECALHO_FONTE = PASTA_KEYS / "chaves_para_placa.h"
CABECALHO_FIRMWARE = (
    Path(__file__).parent.parent / "firmware" / "esp32_autenticador_mqtt" / "auth_keys.h"
)


def _ler_array_c(nome: str, texto: str) -> bytes:
    m = re.search(rf"{nome}\s*\[[^\]]+\]\s*=\s*\{{(.*?)\}}", texto, re.S)
    if m is None:
        raise ValueError(f"array {nome} nao encontrado em {CABECALHO_FONTE}")
    valores = re.findall(r"0x([0-9A-Fa-f]{2})", m.group(1))
    return bytes(int(v, 16) for v in valores)


def _para_array_c(nome: str, dados: bytes) -> str:
    valores = ", ".join(f"0x{b:02X}" for b in dados)
    partes = [valores[i : i + 12 * 6] for i in range(0, len(valores), 12 * 6)]
    # Cada pedaço de 72 caracteres já termina em ", " (12 valores de 6
    # caracteres); juntar com ",\n" gerava ", ," (C inválido).
    corpo = "\n  ".join(partes)
    return f"const uint8_t {nome}[{len(dados)}] = {{\n  {corpo}\n}};\n"


def main() -> None:
    texto = CABECALHO_FONTE.read_text(encoding="utf-8")
    hmac_segredo = _ler_array_c("HMAC_SEGREDO", texto)
    ed25519_pk = _ler_array_c("ED25519_CHAVE_PUBLICA", texto)
    mldsa44_pk = _ler_array_c("MLDSA44_CHAVE_PUBLICA", texto)

    assert len(hmac_segredo) == 32
    assert len(ed25519_pk) == 32
    assert len(mldsa44_pk) == 1312

    # Falcon-512 e XMSS (etapa 4) são opcionais: só entram em auth_keys.h se
    # gerar_chaves_falcon_xmss.py já os colocou em chaves_para_placa.h. Sem
    # eles, a build desses mecanismos falha na compilação (símbolo ausente).
    opcionais = ""
    for macro, nome, tamanho, comentario in (
        ("MECANISMO_FALCON512", "FALCON512_CHAVE_PUBLICA", 897,
         "Falcon-512 — chave publica (a privada fica so no emissor)"),
        ("MECANISMO_XMSS", "XMSS_CHAVE_PUBLICA", 68,
         "XMSS-SHA2_10_256 — chave publica com OID (a privada e o indice ficam so no emissor)"),
    ):
        try:
            pk = _ler_array_c(nome, texto)
        except ValueError:
            continue
        assert len(pk) == tamanho, f"{nome}: {len(pk)} B, esperado {tamanho}"
        opcionais += (f"\n#if MECANISMO_AUTH == {macro}\n// {comentario}\n"
                      f"{_para_array_c(nome, pk)}#endif\n")
        print(f"  {nome:<24} {len(pk)} bytes")

    conteudo = (
        "// auth_keys.h — GERADO AUTOMATICAMENTE por gerar_auth_keys_firmware.py\n"
        "// a partir de emissor/keys/chaves_para_placa.h. NAO EDITAR A MAO:\n"
        "// qualquer edição manual aqui se perde na próxima geração, e é\n"
        "// exatamente esse tipo de cópia manual que já causou uma\n"
        "// divergência entre firmware e emissor neste projeto (ver\n"
        "// corrigir_chaves_assimetricas.py).\n"
        "//\n"
        "// Cada array só é compilado se MECANISMO_AUTH (de limites_mensagem.h)\n"
        "// selecionar aquele mecanismo -- mantém o binário de cada build sem\n"
        "// o material de chave dos outros dois mecanismos.\n"
        "#pragma once\n"
        "#include <stdint.h>\n"
        '#include "limites_mensagem.h"\n\n'
        "#if MECANISMO_AUTH == MECANISMO_HMAC_SHA256\n"
        "// HMAC-SHA-256 — segredo simetrico (emissor e placa usam o MESMO)\n"
        f"{_para_array_c('HMAC_SEGREDO', hmac_segredo)}"
        "#endif\n\n"
        "#if MECANISMO_AUTH == MECANISMO_ED25519\n"
        "// Ed25519 — chave publica (a privada fica so no emissor)\n"
        f"{_para_array_c('ED25519_CHAVE_PUBLICA', ed25519_pk)}"
        "#endif\n\n"
        "#if MECANISMO_AUTH == MECANISMO_MLDSA44\n"
        "// ML-DSA-44 — chave publica (a privada fica so no emissor)\n"
        f"{_para_array_c('MLDSA44_CHAVE_PUBLICA', mldsa44_pk)}"
        "#endif\n"
        f"{opcionais}"
    )
    CABECALHO_FIRMWARE.write_text(conteudo, encoding="utf-8")
    print(f"Gerado: {CABECALHO_FIRMWARE}")
    print(f"  HMAC_SEGREDO           {len(hmac_segredo)} bytes (inalterado)")
    print(f"  ED25519_CHAVE_PUBLICA  {len(ed25519_pk)} bytes")
    print(f"  MLDSA44_CHAVE_PUBLICA  {len(mldsa44_pk)} bytes")


if __name__ == "__main__":
    main()
