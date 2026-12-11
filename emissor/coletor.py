"""
coletor.py — Coletor de resultados da matriz de ataques (registro em CSV).

O coletor registra, por caso de teste (mecanismo + cenário), três eventos
possíveis, nessa ordem:

  1. `registrar_envio`       — quando o comando foi publicado no MQTT.
  2. depois, UM dos dois:
     `registrar_confirmacao` — chegou a confirmação em `status/esp32-teste`.
     `registrar_timeout`     — nenhuma confirmação chegou dentro do prazo.

Cada linha do CSV final representa um caso da matriz, com o resultado
OBSERVADO ao lado do resultado ESPERADO (`CasoTeste`). Este módulo só
registra o que aconteceu; a comparação entre observado e esperado é feita
por `executar_matriz_ataques.py`, que sai com código 1 se houver divergência.
"""

from __future__ import annotations

import csv
import time
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class CasoTeste:
    """Um caso da matriz de ataques (mecanismo × cenário)."""

    mecanismo: str  # "hmac" | "ed25519" | "mldsa44" | "falcon512" | "xmss"
    cenario: str  # "legitimo" | "adulterado" | "chave_nao_autorizada" | "replay"
    device_id: int
    sequencia: int
    envelope: bytes  # payload MQTT publicado (JSON com o autenticador em hex)
    resultado_esperado: str
    motivo_esperado: str | None

    @property
    def identificador(self) -> str:
        """Chave curta para logs/CSV: ex. 'hmac/legitimo'."""
        return f"{self.mecanismo}/{self.cenario}"

CAMPOS_CSV = [
    "rodada_id",
    "caso_id",
    "mecanismo",
    "cenario",
    "device_id",
    "sequencia",
    "tamanho_envelope_bytes",
    "resultado_esperado",
    "motivo_esperado",
    "enviado_em",
    "confirmado_em",
    "latencia_ms",
    "resultado_observado",
    "motivo_observado",
]

STATUS_PENDENTE = "pendente"  # enviado, aguardando confirmação ou timeout
STATUS_CONFIRMADO = "confirmado"
STATUS_TIMEOUT = "timeout"


@dataclass
class _RegistroInterno:
    caso: CasoTeste
    rodada_id: str
    enviado_em: float  # time.time(), epoch segundos
    status: str = STATUS_PENDENTE
    confirmado_em: float | None = None
    resultado_observado: str | None = None
    motivo_observado: str | None = None


@dataclass
class ColetorResultados:
    """Acumula os eventos de envio/confirmação/timeout dos casos e salva em CSV.

    Uso típico (ver `executar_matriz_ataques.py`):
        coletor = ColetorResultados()
        coletor.registrar_envio(caso, rodada_id)
        ... publica caso.envelope no MQTT ...
        coletor.registrar_confirmacao(rodada_id, caso.mecanismo, caso.cenario,
                                      caso.device_id, caso.sequencia, "aceito", "ligar")
        # OU, se o prazo esgotar sem resposta:
        coletor.registrar_timeout(rodada_id, caso.mecanismo, caso.cenario,
                                  caso.device_id, caso.sequencia)
        coletor.salvar_csv(Path("dados/matriz.csv"))
    """

    # A chave inclui o identificador do caso (mecanismo/cenário), e não só a
    # sequência: o cenário "replay" reusa DE PROPÓSITO a sequência do
    # "legitimo" (é o que define um replay).
    _registros: dict[tuple[str, str, int, int, str], _RegistroInterno] = field(default_factory=dict)

    @staticmethod
    def _chave(rodada_id: str, caso: CasoTeste) -> tuple[str, str, int, int, str]:
        if not rodada_id:
            raise ValueError("rodada_id não pode ser vazio")
        # caso_id distingue o replay do legítimo, que reutiliza device/seq.
        return (rodada_id, caso.mecanismo, caso.device_id, caso.sequencia, caso.identificador)

    def registrar_envio(self, caso: CasoTeste, rodada_id: str) -> None:
        """Marca o instante em que o envelope deste caso foi publicado."""
        chave = self._chave(rodada_id, caso)
        if chave in self._registros:
            raise ValueError(
                f"envio já registrado para {caso.identificador}; "
                "cada (mecanismo, cenario) da matriz deve ser enviado uma única vez"
            )
        self._registros[chave] = _RegistroInterno(caso=caso, rodada_id=rodada_id, enviado_em=time.time())

    def _buscar_pendente(self, rodada_id: str, mecanismo: str, cenario: str,
                         device_id: int, sequencia: int) -> _RegistroInterno:
        chave = (rodada_id, mecanismo, device_id, sequencia, f"{mecanismo}/{cenario}")
        if chave not in self._registros:
            raise KeyError(
                f"nenhum envio para rodada={rodada_id!r}, device_id={device_id}, "
                f"sequencia={sequencia}, caso={mecanismo}/{cenario}"
            )
        registro = self._registros[chave]
        if registro.status != STATUS_PENDENTE:
            raise ValueError(
                f"caso {registro.caso.identificador} já tem resultado registrado "
                f"({registro.status}); não é esperado registrar duas vezes"
            )
        return registro

    def registrar_confirmacao(
        self, rodada_id: str, mecanismo: str, cenario: str, device_id: int,
        sequencia: int, resultado_observado: str, motivo_observado: str | None = None
    ) -> None:
        """Marca que uma Confirmacao chegou para este (mecanismo, cenario).

        `resultado_observado` é o que foi de fato observado (ex.: "aceito",
        "rejeitado") -- não precisa coincidir com `resultado_esperado` do
        CasoTeste; divergência é exatamente o que a conferência manual do
        CSV serve para detectar.
        """
        registro = self._buscar_pendente(rodada_id, mecanismo, cenario, device_id, sequencia)
        registro.confirmado_em = time.time()
        registro.status = STATUS_CONFIRMADO
        registro.resultado_observado = resultado_observado
        registro.motivo_observado = motivo_observado

    def registrar_timeout(self, rodada_id: str, mecanismo: str, cenario: str,
                          device_id: int, sequencia: int) -> None:
        """Marca que o prazo se esgotou sem nenhuma confirmação chegar."""
        registro = self._buscar_pendente(rodada_id, mecanismo, cenario, device_id, sequencia)
        registro.status = STATUS_TIMEOUT
        registro.resultado_observado = "sem_resposta"
        registro.motivo_observado = "timeout_aguardando_confirmacao"

    def linhas(self) -> list[dict]:
        """Retorna as linhas acumuladas, na ordem em que os envios foram registrados."""
        linhas = []
        for registro in self._registros.values():
            caso = registro.caso
            latencia_ms = None
            if registro.confirmado_em is not None:
                latencia_ms = round((registro.confirmado_em - registro.enviado_em) * 1000, 3)
            linhas.append(
                {
                    "rodada_id": registro.rodada_id,
                    "caso_id": caso.identificador,
                    "mecanismo": caso.mecanismo,
                    "cenario": caso.cenario,
                    "device_id": caso.device_id,
                    "sequencia": caso.sequencia,
                    "tamanho_envelope_bytes": len(caso.envelope),
                    "resultado_esperado": caso.resultado_esperado,
                    "motivo_esperado": caso.motivo_esperado or "",
                    "enviado_em": registro.enviado_em,
                    "confirmado_em": registro.confirmado_em if registro.confirmado_em is not None else "",
                    "latencia_ms": latencia_ms if latencia_ms is not None else "",
                    "resultado_observado": registro.resultado_observado or STATUS_PENDENTE,
                    "motivo_observado": registro.motivo_observado or "",
                }
            )
        return linhas

    def salvar_csv(self, caminho: Path) -> None:
        caminho.parent.mkdir(parents=True, exist_ok=True)
        with caminho.open("w", newline="", encoding="utf-8") as arquivo:
            escritor = csv.DictWriter(arquivo, fieldnames=CAMPOS_CSV)
            escritor.writeheader()
            for linha in self.linhas():
                escritor.writerow(linha)

    def pendentes(self) -> list[CasoTeste]:
        """Casos com envio registrado mas sem confirmação/timeout ainda."""
        return [
            r.caso for r in self._registros.values() if r.status == STATUS_PENDENTE
        ]
