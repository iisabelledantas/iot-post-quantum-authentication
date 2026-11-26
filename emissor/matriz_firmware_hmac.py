"""
matriz_firmware_hmac.py — Matriz de validação para o FIRMWARE REAL (HMAC-SHA-256).

Por que existe, além de `matriz_validacao.py`: aquela matriz monta o envelope
binário (9 B + assinatura), formato que o firmware atual NÃO lê. O firmware
(`firmware/fase1_mqtt_tls_test`) recebe JSON `{"acao","seq","mac"}`, verifica
o HMAC sobre o payload canônico `>IBI` (device_id fixo = 1) e só então exige
`seq == ultima + 1`. Este módulo monta os 4 cenários nesse formato, com os
resultados que o código do firmware produz, e (em `executar_matriz_hmac.py`)
os envia de verdade à placa.

Escopo: só HMAC-SHA-256. Ed25519 e ML-DSA-44 ainda não têm verificação nem
formato de mensagem definidos no firmware — não são montados aqui.

Ordem de checagem no firmware (importa para o resultado esperado):
  1. formato JSON            -> "formato-invalido"
  2. autenticador (HMAC)     -> "autenticacao-invalida"   (não consome sequência)
  3. sequência == ultima + 1 -> "sequencia-invalida"
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass

import hmac as _hmac
import hashlib

from autenticacao import assinar_hmac

DEVICE_ID_FIRMWARE = 1  # fixo no verificarAutenticador() do .ino

CENARIOS = ("legitimo", "adulterado", "chave_nao_autorizada", "replay")


@dataclass(frozen=True)
class CasoFirmware:
    cenario: str
    sequencia: int
    payload: bytes  # JSON exato que será publicado em comandos/esp32-teste
    resultado_esperado: str  # "aceito" | "rejeitado"
    detalhe_esperado: str  # campo "detalhe" da resposta do firmware


def canonico(acao: str, sequencia: int) -> bytes:
    operacao = 1 if acao == "ligar" else 0
    return struct.pack(">IBI", DEVICE_ID_FIRMWARE, operacao, sequencia)


def _json(acao: str, sequencia: int, mac_hex: str) -> bytes:
    return json.dumps(
        {"acao": acao, "seq": sequencia, "mac": mac_hex}, separators=(",", ":")
    ).encode("ascii")


def montar_casos_hmac(sequencia_inicial: int = 1) -> list[CasoFirmware]:
    """4 casos, na ordem em que devem ser enviados.

    `sequencia_inicial` deve ser a PRÓXIMA sequência que a placa espera
    (1 logo após o boot/reset). O replay reenvia o legítimo, que já consumiu
    `sequencia_inicial`.
    """
    n = sequencia_inicial

    legitimo = _json("ligar", n, assinar_hmac(canonico("ligar", n)).hex())

    # adulterado: MAC calculado para "ligar", mas a ação enviada é "desligar".
    adulterado = _json("desligar", n + 1, assinar_hmac(canonico("ligar", n + 1)).hex())

    # chave não autorizada: MAC correto no formato, mas de outro segredo.
    outro_segredo = os.urandom(32)
    mac_errado = _hmac.new(outro_segredo, canonico("ligar", n + 1), hashlib.sha256).hexdigest()
    chave_errada = _json("ligar", n + 1, mac_errado)

    return [
        CasoFirmware("legitimo", n, legitimo, "aceito", "ligar"),
        CasoFirmware("adulterado", n + 1, adulterado, "rejeitado", "autenticacao-invalida"),
        CasoFirmware("chave_nao_autorizada", n + 1, chave_errada, "rejeitado", "autenticacao-invalida"),
        # replay: mesmos bytes do legítimo. A assinatura é válida; quem rejeita
        # é a checagem de sequência (seq n != n + 1 esperado).
        CasoFirmware("replay", n, legitimo, "rejeitado", "sequencia-invalida"),
    ]
