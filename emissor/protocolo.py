"""
protocolo.py — Formato canônico do comando (9 bytes) e da confirmação.

Esta é a base compartilhada entre as duas tarefas da Isabelle:
  1. "Implementar emissor e formato dos comandos"
  2. "Gerar chaves de teste e exemplos autenticados"

e também o contrato que a Larissa precisa seguir no firmware (verificadores
e acionamento do LED), conforme a Fase 5 do roteiro de implementação
("payload canônico"): os mesmos 9 bytes abaixo são o que entra na função de
assinatura/MAC nos três mecanismos (HMAC, Ed25519, ML-DSA-44).

*** COMBINADO QUE PRECISA SER CONFIRMADO COM A LARISSA ***
Os valores de OPERACAO_DESLIGAR/LIGAR (0x00 / 0x01) e a ordem dos campos
(device_id, operacao, sequencia, big-endian) são uma convenção que escolhi
de forma razoável, mas o firmware (parser da Fase 3) precisa usar
EXATAMENTE a mesma convenção, byte a byte, ou a verificação de assinatura
vai falhar sempre. Avise a Larissa sobre este arquivo antes dela escrever
o parser do lado do ESP32.

Formato do comando (9 bytes, antes de qualquer assinatura/MAC):

    [ device_id: 4 bytes big-endian ][ operacao: 1 byte ][ sequencia: 4 bytes big-endian ]

Formato da confirmação (publicada pelo dispositivo em status/<device_id>):
JSON simples, por legibilidade (diferente do comando, que é binário e
compacto para refletir o custo real de transmissão) — a confirmação não
entra na medição de "tamanho de mensagem" do experimento, então não há
motivo para binarizá-la também.

    {"device_id": <int>, "sequencia": <int>, "status": "executado" | "rejeitado",
     "motivo": "<opcional, só quando rejeitado: 'assinatura_invalida' | 'replay'>"}
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass

# --- Operações suportadas -----------------------------------------------

OPERACAO_DESLIGAR = 0x00
OPERACAO_LIGAR = 0x01

NOMES_OPERACAO = {
    OPERACAO_DESLIGAR: "desligar",
    OPERACAO_LIGAR: "ligar",
}

# --- Formato binário do comando (payload canônico, 9 bytes) -------------

# '>' = big-endian, 'I' = uint32 (device_id), 'B' = uint8 (operacao),
# 'I' = uint32 (sequencia)
_FORMATO_COMANDO = ">IBI"
TAMANHO_COMANDO = struct.calcsize(_FORMATO_COMANDO)  # deve dar 9 bytes
assert TAMANHO_COMANDO == 9, f"formato do comando mudou de tamanho: {TAMANHO_COMANDO} bytes"


@dataclass(frozen=True)
class Comando:
    device_id: int
    operacao: int
    sequencia: int

    def __post_init__(self) -> None:
        if not (0 <= self.device_id <= 0xFFFFFFFF):
            raise ValueError("device_id deve caber em 4 bytes (0..4294967295)")
        if self.operacao not in NOMES_OPERACAO:
            raise ValueError(f"operacao desconhecida: {self.operacao!r}")
        if not (0 <= self.sequencia <= 0xFFFFFFFF):
            raise ValueError("sequencia deve caber em 4 bytes (0..4294967295)")

    def empacotar(self) -> bytes:
        """Serializa o comando nos 9 bytes canônicos (o que é assinado/MAC'd)."""
        return struct.pack(_FORMATO_COMANDO, self.device_id, self.operacao, self.sequencia)

    @staticmethod
    def desempacotar(dados: bytes) -> "Comando":
        if len(dados) != TAMANHO_COMANDO:
            raise ValueError(
                f"payload de comando com tamanho errado: esperado {TAMANHO_COMANDO} bytes, "
                f"recebido {len(dados)}"
            )
        device_id, operacao, sequencia = struct.unpack(_FORMATO_COMANDO, dados)
        return Comando(device_id=device_id, operacao=operacao, sequencia=sequencia)

    @staticmethod
    def desempacotar_prefixo(dados: bytes) -> "Comando":
        """Como `desempacotar`, mas aceita mensagens MAIORES que 9 bytes e lê
        só os primeiros TAMANHO_COMANDO bytes, ignorando o restante.

        Usado pelo `dispositivo_simulado.py`: a partir da Fase 4/5, a
        mensagem publicada é [payload de 9 bytes][assinatura/MAC], e o
        dispositivo simulado não verifica autenticidade (isso é
        responsabilidade do firmware real) — só precisa decodificar o
        comando em si para continuar testando publicação+confirmação
        independente de qual mecanismo (e portanto qual tamanho de
        assinatura) o emissor estiver usando.
        """
        if len(dados) < TAMANHO_COMANDO:
            raise ValueError(
                f"mensagem curta demais para conter um comando: {len(dados)} bytes, "
                f"esperado pelo menos {TAMANHO_COMANDO}"
            )
        return Comando.desempacotar(dados[:TAMANHO_COMANDO])

    def __str__(self) -> str:
        nome_op = NOMES_OPERACAO.get(self.operacao, f"0x{self.operacao:02X}")
        return f"Comando(device_id={self.device_id}, operacao={nome_op}, sequencia={self.sequencia})"


# --- Confirmação (status) -----------------------------------------------

STATUS_EXECUTADO = "executado"
STATUS_REJEITADO = "rejeitado"

MOTIVO_ASSINATURA_INVALIDA = "assinatura_invalida"
MOTIVO_REPLAY = "replay"


@dataclass(frozen=True)
class Confirmacao:
    device_id: int
    sequencia: int
    status: str
    motivo: str | None = None

    def empacotar_json(self) -> bytes:
        corpo = {"device_id": self.device_id, "sequencia": self.sequencia, "status": self.status}
        if self.motivo is not None:
            corpo["motivo"] = self.motivo
        return json.dumps(corpo, ensure_ascii=False).encode("utf-8")

    @staticmethod
    def desempacotar_json(dados: bytes) -> "Confirmacao":
        corpo = json.loads(dados.decode("utf-8"))
        return Confirmacao(
            device_id=int(corpo["device_id"]),
            sequencia=int(corpo["sequencia"]),
            status=str(corpo["status"]),
            motivo=corpo.get("motivo"),
        )


# --- Envelope autenticado (Fase 5 do roteiro: payload + assinatura/MAC) -

# Estrutura final publicada em comandos/<id> a partir da Fase 4/5:
#   [ payload canonico: 9 bytes ][ assinatura/MAC: N bytes ]
#   N = 32 (HMAC-SHA-256) | 64 (Ed25519) | 2420 (ML-DSA-44)
#
# Repare que N varia por mecanismo, mas isso não é um problema: cada build
# do firmware roda com só um mecanismo por vez (decisão já tomada no
# roteiro), então o ESP32 sempre sabe de antemão qual tamanho esperar.
# Nenhum byte extra identifica o mecanismo dentro da mensagem.

def empacotar_envelope(comando: "Comando", assinatura: bytes) -> bytes:
    """Monta a mensagem final publicada no MQTT: payload canônico + assinatura/MAC."""
    return comando.empacotar() + assinatura


def separar_envelope(dados: bytes) -> tuple[bytes, bytes]:
    """Inverso de `empacotar_envelope`: devolve (payload_9_bytes, resto_assinatura)."""
    if len(dados) < TAMANHO_COMANDO:
        raise ValueError(
            f"envelope curto demais: {len(dados)} bytes, esperado pelo menos {TAMANHO_COMANDO}"
        )
    return dados[:TAMANHO_COMANDO], dados[TAMANHO_COMANDO:]


# --- Nomes de tópico MQTT (mesma convenção do roteiro e do smoke test) --

def topico_comandos(device_id: int) -> str:
    return f"comandos/{device_id}"


def topico_status(device_id: int) -> str:
    return f"status/{device_id}"
