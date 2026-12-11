"""
teste_payload_canonico_multimecanismo.py — Valida, OFFLINE (sem MQTT, sem
placa), que o payload canônico de 9 bytes (device_id + operação + sequência)
é o mesmo em todos os mecanismos e que o emissor assina exatamente esse
payload.

O que este teste confere:
  1. Os 9 bytes assinados são os mesmos para todos os mecanismos, para o mesmo
     comando, usando a função `matriz_ataques.canonico` dos scripts de coleta.
  2. O comando JSON montado por `executar_rodada_metricas._payload_legitimo`
     (o mesmo usado na caracterização e nas rodadas de latência) é aceito pela
     verificação de `autenticacao.verify`, com as chaves de
     `keys/chaves_para_placa.h`.
  3. O mesmo autenticador é rejeitado para um payload adulterado.

Isso não prova que o ESP32 vai aceitar/rejeitar do mesmo jeito -- quem prova
é a matriz executada contra a placa (`executar_matriz_ataques.py`).

Por padrão, testa os mecanismos sem estado. O XMSS só é testado se pedido
explicitamente (`python3 teste_payload_canonico_multimecanismo.py xmss`),
porque cada execução consome um índice da chave XMSS REAL em `keys/`.
"""

from __future__ import annotations

import json
import sys

from autenticacao import load_c_array, verify
from executar_rodada_metricas import _payload_legitimo
from matriz_ataques import canonico
from mecanismos import MECANISMOS

MECANISMO_PARA_NOME_VERIFY = {
    "hmac": "hmac-sha256",
    "ed25519": "ed25519",
    "mldsa44": "ml-dsa-44",
    "falcon512": "falcon-512",
    "xmss": "xmss-sha2_10_256",
}

CHAVE_PUBLICA_PARA_VERIFY = {
    "hmac": None,
    "ed25519": lambda: load_c_array("ED25519_CHAVE_PUBLICA"),
    "mldsa44": lambda: load_c_array("MLDSA44_CHAVE_PUBLICA"),
    "falcon512": lambda: load_c_array("FALCON512_CHAVE_PUBLICA"),
    "xmss": lambda: load_c_array("XMSS_CHAVE_PUBLICA"),
}

SEM_ESTADO = ["ed25519", "falcon512", "hmac", "mldsa44"]


def main() -> None:
    pedidos = sys.argv[1:] or SEM_ESTADO
    desconhecidos = sorted(set(pedidos) - set(MECANISMOS))
    if desconhecidos:
        raise SystemExit(f"mecanismos desconhecidos: {desconhecidos}")
    sequencia = 777  # ímpar -> _payload_legitimo usa a ação "ligar"
    acao = "ligar"

    # --- 1) mesmo payload canônico para todos ---
    canonico_esperado = canonico(acao, sequencia)
    assert len(canonico_esperado) == 9
    print(f"Payload canônico (9 bytes), comum a todos os mecanismos: {canonico_esperado.hex()}\n")

    for nome in pedidos:
        payload_mqtt = _payload_legitimo(nome, sequencia)
        comando = json.loads(payload_mqtt)
        assert comando["acao"] == acao and comando["seq"] == sequencia
        mac = bytes.fromhex(comando["mac"])

        # --- 2) o que o emissor assinou é aceito pela verificação ---
        nome_verify = MECANISMO_PARA_NOME_VERIFY[nome]
        chave_publica = CHAVE_PUBLICA_PARA_VERIFY[nome]
        chave_publica = chave_publica() if chave_publica else None
        aceito = verify(nome_verify, canonico_esperado, mac, chave_publica)
        assert aceito, f"{nome}: a verificação REJEITOU uma assinatura legítima"

        # --- 3) um payload adulterado deve ser rejeitado ---
        canonico_adulterado = bytearray(canonico_esperado)
        canonico_adulterado[0] ^= 0xFF  # mexe no device_id
        rejeitado = not verify(nome_verify, bytes(canonico_adulterado), mac, chave_publica)
        assert rejeitado, f"{nome}: a verificação ACEITOU um payload adulterado"

        print(
            f"OK {nome:8} seq={sequencia}  mac={len(mac):>5} bytes  "
            f"json={len(payload_mqtt):>5} bytes  legitimo=aceito  adulterado=rejeitado"
        )

    print(f"\nTESTE PASSOU: payload canônico idêntico e assinaturas corretas em {', '.join(pedidos)}.")


if __name__ == "__main__":
    main()
