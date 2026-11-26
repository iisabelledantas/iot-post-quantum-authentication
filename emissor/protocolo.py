from __future__ import annotations

import json
import struct
from dataclasses import dataclass

OPERACAO_DESLIGAR = 0x00
OPERACAO_LIGAR = 0x01

NOMES_OPERACAO = {
    OPERACAO_DESLIGAR: "desligar",
    OPERACAO_LIGAR: "ligar",
}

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

    def __str__(self) -> str:
        nome_op = NOMES_OPERACAO.get(self.operacao, f"0x{self.operacao:02X}")
        return f"Comando(device_id={self.device_id}, operacao={nome_op}, sequencia={self.sequencia})"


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

def topico_comandos(device_id: int) -> str:
    return f"comandos/{device_id}"


def topico_status(device_id: int) -> str:
    return f"status/{device_id}"
