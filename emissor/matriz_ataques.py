"""
matriz_ataques.py — Matriz de validação da Fase 6 para o FIRMWARE REAL,
generalizada para os mecanismos (HMAC-SHA-256, Ed25519, ML-DSA-44 na Fase 6;
Falcon-512 e XMSS acrescentados na etapa 4 da análise de viabilidade).

Substitui/generaliza `matriz_firmware_hmac.py` (que cobria só HMAC). O
formato de mensagem é o JSON real que o firmware lê: `{"acao","seq","mac"}`,
MAC/assinatura sobre o payload canônico `>IBI` (device_id fixo = 1).

Ordem de checagem no firmware (importa para o resultado esperado -- ver
`verificarAutenticador()` e o corpo de `callback_mqtt` em
esp32_autenticador_mqtt.ino):
  1. formato JSON                 -> "formato-invalido"      (não testado aqui)
  2. autenticador (HMAC/assinatura) -> "autenticacao-invalida" (não consome sequência)
  3. sequência <= ultima aceita     -> "sequencia-invalida"
     (Fase 6: o firmware rejeita <=, não exige EXATAMENTE +1 -- tolera uma
     mensagem legítima perdida no meio do caminho sem travar o sistema.)

Os 4 cenários, por mecanismo:
  legitimo              -- assinado com a chave certa, sequência nova. Esperado: aceito.
  adulterado             -- assinado corretamente, mas a ação enviada no JSON
                            não é a que foi assinada (muda 1 byte do payload
                            canônico DEPOIS de calcular a assinatura/MAC).
                            Esperado: rejeitado / autenticacao-invalida.
  chave_nao_autorizada   -- assinado com uma chave/segredo gerado de forma
                            INDEPENDENTE da chave provisionada na placa (não
                            é uma variação da chave certa). Esperado:
                            rejeitado / autenticacao-invalida.
  replay                 -- reenvio EXATO (mesmos bytes) do caso legítimo já
                            aceito antes. Esperado: rejeitado / sequencia-invalida.

Uso (só monta os casos em memória -- quem envia de verdade é
`executar_matriz_ataques.py`):
    from matriz_ataques import montar_casos
    casos = montar_casos("ed25519", sequencia_inicial=1, pasta_chaves=Path("keys"))
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_44

from mecanismos import MECANISMOS, autenticar

DEVICE_ID_FIRMWARE = 1  # fixo no verificarAutenticador() do .ino
CENARIOS = ("legitimo", "adulterado", "chave_nao_autorizada", "replay")


@dataclass(frozen=True)
class CasoFirmware:
    mecanismo: str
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


def _chave_nao_autorizada(nome_mecanismo: str) -> bytes:
    """Gera uma chave/segredo INDEPENDENTE da chave provisionada na placa.

    Não é uma variação da chave certa -- é um par/segredo novo, gerado do
    zero a cada chamada, exatamente como o roteiro da Fase 6 pede ("é
    importante que esse par 'errado' seja gerado de forma independente, não
    apenas uma variação da chave correta").
    """
    if nome_mecanismo == "hmac":
        return os.urandom(32)
    if nome_mecanismo == "ed25519":
        return Ed25519PrivateKey.generate().private_bytes_raw()
    if nome_mecanismo == "mldsa44":
        _pk_independente, sk_independente = ML_DSA_44.keygen()
        return sk_independente
    if nome_mecanismo == "falcon512":
        from refs_c.refs_ctypes import Falcon512

        sk_independente, _pk_independente = Falcon512().gerar_chaves()
        return sk_independente
    if nome_mecanismo == "xmss":
        # Par XMSS novo e descartável: assina uma vez só e é jogado fora,
        # então não há índice a persistir.
        from estado_xmss import NOME_PARAMETRO
        from refs_c.refs_ctypes import XMSS

        sk_independente, _pk_independente = XMSS(NOME_PARAMETRO).gerar_chaves()
        return bytes(sk_independente)
    raise ValueError(f"mecanismo desconhecido: {nome_mecanismo!r}")


def montar_casos(
    nome_mecanismo: str, sequencia_inicial: int, pasta_chaves: Path
) -> list[CasoFirmware]:
    """4 casos, na ordem em que devem ser enviados.

    `sequencia_inicial` deve ser a PRÓXIMA sequência que a placa espera
    (1 logo após o boot/reset, ou `ultima_aceita + 1` se a placa já processou
    comandos antes). O replay reenvia o legítimo, que já consumiu
    `sequencia_inicial`.
    """
    if nome_mecanismo not in MECANISMOS:
        raise ValueError(f"mecanismo desconhecido: {nome_mecanismo!r} (opcoes: {sorted(MECANISMOS)})")
    mecanismo = MECANISMOS[nome_mecanismo]
    n = sequencia_inicial

    # Assinaturas com a chave CERTA passam por autenticar(): idêntico para
    # HMAC/Ed25519/ML-DSA-44/Falcon-512 e, no XMSS, persiste o índice antes
    # de assinar (cada chamada consome um índice da chave provisionada).
    # --- legitimo ---
    payload_legitimo = canonico("ligar", n)
    mac_legitimo = autenticar(nome_mecanismo, pasta_chaves, payload_legitimo)
    legitimo = _json("ligar", n, mac_legitimo.hex())

    # --- adulterado: assina "ligar", mas envia "desligar" no JSON. A
    # assinatura foi calculada sobre um payload canônico diferente do que o
    # firmware vai reconstruir a partir do JSON recebido, então não bate. ---
    payload_assinado_adulterado = canonico("ligar", n + 1)
    mac_adulterado = autenticar(nome_mecanismo, pasta_chaves, payload_assinado_adulterado)
    adulterado = _json("desligar", n + 1, mac_adulterado.hex())

    # --- chave_nao_autorizada: payload correto, assinado com uma chave
    # gerada de forma independente da chave certa. ---
    chave_errada = _chave_nao_autorizada(nome_mecanismo)
    payload_chave_errada = canonico("ligar", n + 1)
    mac_chave_errada = mecanismo.assinar(chave_errada, payload_chave_errada)
    chave_nao_autorizada = _json("ligar", n + 1, mac_chave_errada.hex())

    return [
        CasoFirmware(nome_mecanismo, "legitimo", n, legitimo, "aceito", "ligar"),
        CasoFirmware(nome_mecanismo, "adulterado", n + 1, adulterado, "rejeitado", "autenticacao-invalida"),
        CasoFirmware(nome_mecanismo, "chave_nao_autorizada", n + 1, chave_nao_autorizada, "rejeitado", "autenticacao-invalida"),
        # replay: mesmos bytes do legítimo, já aceito antes. Quem rejeita é a
        # checagem de sequência (n <= ultima aceita, que já é n).
        CasoFirmware(nome_mecanismo, "replay", n, legitimo, "rejeitado", "sequencia-invalida"),
    ]
