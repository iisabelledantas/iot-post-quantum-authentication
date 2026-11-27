"""
matriz_validacao.py — Matriz de validação: 12 combinações (3 mecanismos × 4 cenários).

ATUALIZAÇÃO (Fase 6): este módulo é o artefato da Fase 4 ("preparar a matriz
e o coletor com registros SIMULADOS") e monta um envelope binário que o
firmware real não lê -- mantido por histórico, não por ser a fonte de
verdade atual. A nota abaixo sobre o replay ficou desatualizada: o
anti-replay JÁ FOI implementado no firmware (Fase 6,
`esp32_autenticador_mqtt.ino`), então `RESULTADO_ACEITO_PENDENTE_ANTIRREPLAY`
não reflete mais o comportamento real da placa para esse cenário. A matriz
ATUAL, no formato JSON que o firmware de fato recebe e já considerando o
anti-replay, está em `matriz_ataques.py`
(offline: `teste_matriz_ataques.py`; contra hardware real:
`executar_matriz_ataques.py`) -- use esses para a Fase 6, não este arquivo.
`dados/matriz_resultados_simulado.csv`, gerado a partir daqui, também está
desatualizado pelo mesmo motivo.

Critério de conclusão da tarefa ("Preparar a matriz de validação e o
coletor"): "Montar as 12 combinações e testar registros simulados de envio,
confirmação e timeout. Fornecer um comando para o teste HMAC."

Os 4 cenários, por mecanismo (HMAC-SHA-256, Ed25519, ML-DSA-44):

  1. legitimo              — envelope correto, assinado com a chave certa.
                              Esperado: aceito.
  2. adulterado             — mesmo envelope, mas um byte do payload (antes
                              da assinatura) foi alterado depois de assinar.
                              A assinatura não bate mais com o payload.
                              Esperado: rejeitado / assinatura_invalida.
  3. chave_nao_autorizada   — payload assinado com uma chave DIFERENTE da
                              que a placa reconhece (gerada independentemente,
                              mesma função de `gerar_chaves.py`, mas outro
                              par/segredo). Esperado: rejeitado /
                              assinatura_invalida.
  4. replay                 — reenvio EXATO (mesmos bytes, mesma sequência)
                              de um envelope legítimo já "aceito" antes.

IMPORTANTE sobre o cenário "replay": o firmware ainda não implementa a
checagem de número de sequência (isso está planejado para mais adiante no
roteiro — proteção anti-replay). Então, do ponto de vista só da
verificação criptográfica (assinatura/MAC), um replay é indistinguível de
um envio legítimo: a assinatura é válida porque o payload não mudou. Por
isso este script NÃO inventa que o replay seria "rejeitado" — isso seria
simular um comportamento que o firmware ainda não tem. O resultado
esperado documentado aqui é "aceito_pela_criptografia_pendente_antirreplay",
com uma nota explicando que a rejeição real depende de um controle que
ainda falta implementar. Avise a Larissa sobre essa lacuna conhecida.

Não inventamos resultados de desempenho nem comportamento de hardware que
não foi testado: os CasoTeste abaixo descrevem o resultado ESPERADO pela
lógica do protocolo (o que qualquer verificador correto, em qualquer
implementação, deveria concluir a partir dos bytes), não uma medição feita
em uma placa real.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from gerar_chaves import gerar_par_ed25519, gerar_par_mldsa44, gerar_segredo_hmac
from mecanismos import MECANISMOS
from protocolo import Comando, empacotar_envelope

EXEMPLOS_PADRAO = Path(__file__).parent / "dados" / "exemplos_autenticados.json"

# --- Cenários -------------------------------------------------------------

CENARIO_LEGITIMO = "legitimo"
CENARIO_ADULTERADO = "adulterado"
CENARIO_CHAVE_NAO_AUTORIZADA = "chave_nao_autorizada"
CENARIO_REPLAY = "replay"

CENARIOS = (CENARIO_LEGITIMO, CENARIO_ADULTERADO, CENARIO_CHAVE_NAO_AUTORIZADA, CENARIO_REPLAY)

# --- Resultados esperados --------------------------------------------------

RESULTADO_ACEITO = "aceito"
RESULTADO_REJEITADO = "rejeitado"
# ver nota no docstring do módulo sobre por que este terceiro valor existe
RESULTADO_ACEITO_PENDENTE_ANTIRREPLAY = "aceito_pela_criptografia_pendente_antirreplay"

MOTIVO_ASSINATURA_INVALIDA = "assinatura_invalida"
MOTIVO_REPLAY_NAO_IMPLEMENTADO = (
    "replay_nao_detectado: firmware ainda nao verifica numero de sequencia"
)

@dataclass(frozen=True)
class CasoTeste:
    """Um dos 12 casos da matriz."""

    mecanismo: str  # "hmac" | "ed25519" | "mldsa44"
    cenario: str  # um dos CENARIOS acima
    device_id: int
    sequencia: int
    envelope: bytes  # payload (9 bytes) + assinatura/MAC, pronto para publicar
    resultado_esperado: str
    motivo_esperado: str | None

    @property
    def identificador(self) -> str:
        """Chave curta para logs/CSV: ex. 'hmac/legitimo'."""
        return f"{self.mecanismo}/{self.cenario}"


def _gerar_chave_nao_autorizada(nome_mecanismo: str) -> bytes:
    """Gera uma chave PRIVADA independente (diferente da usada por `gerar_chaves.py`
    para o emissor/placa reais), para simular uma assinatura feita por quem não
    tem a chave correta."""
    if nome_mecanismo == "hmac":
        return gerar_segredo_hmac()
    if nome_mecanismo == "ed25519":
        sk, _pk = gerar_par_ed25519()
        return sk
    if nome_mecanismo == "mldsa44":
        _pk, sk = gerar_par_mldsa44()
        return sk
    raise ValueError(f"mecanismo desconhecido: {nome_mecanismo!r}")


def _flip_um_byte(dados: bytes, indice: int = 0) -> bytes:
    """Inverte os bits de um byte do payload (por padrão, o primeiro byte de
    device_id), simulando adulteração em trânsito."""
    alterado = bytearray(dados)
    alterado[indice] ^= 0xFF
    return bytes(alterado)


def montar_matriz(
    exemplos_path: Path = EXEMPLOS_PADRAO,
) -> list[CasoTeste]:
    """Monta 12 casos usando os vetores versionados, sem chaves privadas locais.

    O primeiro vetor é o comando legítimo; o segundo fornece o caso adulterado
    (a assinatura/MAC versionado é preservado e o payload muda); o terceiro
    fornece o payload para a assinatura com chave não autorizada. Assim, rodar
    a matriz não exige regenerar chaves nem arquivos ignorados em `keys/`.
    """
    dados = json.loads(exemplos_path.read_text(encoding="utf-8"))
    exemplos = dados["exemplos"]
    if len(exemplos) < 3:
        raise ValueError(f"{exemplos_path} precisa conter ao menos 3 exemplos")

    def exemplo(mecanismo: str, indice: int) -> tuple[Comando, bytes, bytes]:
        registro = exemplos[indice]
        comando_json = registro["comando"]
        comando = Comando(
            device_id=comando_json["device_id"],
            operacao=comando_json["operacao"],
            sequencia=comando_json["sequencia"],
        )
        payload = bytes.fromhex(registro["payload_hex"])
        if payload != comando.empacotar():
            raise ValueError(f"payload_hex inconsistente no exemplo {indice + 1}")
        nomes = {"hmac": "hmac_sha256", "ed25519": "ed25519", "mldsa44": "mldsa44"}
        bloco = registro[nomes[mecanismo]]
        campo_assinatura = "mac_hex" if mecanismo == "hmac" else "assinatura_hex"
        return comando, payload, bytes.fromhex(bloco[campo_assinatura])

    casos: list[CasoTeste] = []

    for nome_mecanismo in ("hmac", "ed25519", "mldsa44"):
        mecanismo = MECANISMOS[nome_mecanismo]

        # 1) legitimo --------------------------------------------------
        comando_legitimo, payload_legitimo, assinatura_legitima = exemplo(nome_mecanismo, 0)
        seq_legitimo = comando_legitimo.sequencia
        envelope_legitimo = payload_legitimo + assinatura_legitima
        caso_legitimo = CasoTeste(
            mecanismo=nome_mecanismo,
            cenario=CENARIO_LEGITIMO,
            device_id=comando_legitimo.device_id,
            sequencia=seq_legitimo,
            envelope=envelope_legitimo,
            resultado_esperado=RESULTADO_ACEITO,
            motivo_esperado=None,
        )
        casos.append(caso_legitimo)

        # 2) adulterado --------------------------------------------------
        # payload próprio (sequência diferente), assinado corretamente e
        # depois alterado -- a assinatura deixa de corresponder ao payload.
        comando_adulterado, payload_original, assinatura_adulterada = exemplo(nome_mecanismo, 1)
        seq_adulterado = comando_adulterado.sequencia
        payload_alterado = _flip_um_byte(payload_original, indice=0)  # mexe no device_id
        envelope_adulterado = payload_alterado + assinatura_adulterada
        casos.append(
            CasoTeste(
                mecanismo=nome_mecanismo,
                cenario=CENARIO_ADULTERADO,
                device_id=comando_adulterado.device_id,
                sequencia=seq_adulterado,
                envelope=envelope_adulterado,
                resultado_esperado=RESULTADO_REJEITADO,
                motivo_esperado=MOTIVO_ASSINATURA_INVALIDA,
            )
        )

        # 3) chave_nao_autorizada ----------------------------------------
        comando_chave_errada, payload_chave_errada, _ = exemplo(nome_mecanismo, 2)
        seq_chave_errada = comando_chave_errada.sequencia
        chave_errada = _gerar_chave_nao_autorizada(nome_mecanismo)
        assinatura_chave_errada = mecanismo.assinar(chave_errada, payload_chave_errada)
        envelope_chave_errada = empacotar_envelope(comando_chave_errada, assinatura_chave_errada)
        casos.append(
            CasoTeste(
                mecanismo=nome_mecanismo,
                cenario=CENARIO_CHAVE_NAO_AUTORIZADA,
                device_id=comando_chave_errada.device_id,
                sequencia=seq_chave_errada,
                envelope=envelope_chave_errada,
                resultado_esperado=RESULTADO_REJEITADO,
                motivo_esperado=MOTIVO_ASSINATURA_INVALIDA,
            )
        )

        # 4) replay --------------------------------------------------------
        # reenvio EXATO do envelope legítimo (mesmos bytes, mesma sequência)
        casos.append(
            CasoTeste(
                mecanismo=nome_mecanismo,
                cenario=CENARIO_REPLAY,
                device_id=comando_legitimo.device_id,
                sequencia=seq_legitimo,
                envelope=envelope_legitimo,
                resultado_esperado=RESULTADO_ACEITO_PENDENTE_ANTIRREPLAY,
                motivo_esperado=MOTIVO_REPLAY_NAO_IMPLEMENTADO,
            )
        )

    return casos


def main() -> None:
    casos = montar_matriz()
    assert len(casos) == 12, f"esperado 12 casos, obtido {len(casos)}"

    print(f"Matriz de validação montada: {len(casos)} casos\n")
    print(f"{'caso':30} {'seq':>6} {'bytes':>7}  resultado_esperado")
    print("-" * 80)
    for caso in casos:
        print(
            f"{caso.identificador:30} {caso.sequencia:>6} {len(caso.envelope):>7}  "
            f"{caso.resultado_esperado}"
            + (f" ({caso.motivo_esperado})" if caso.motivo_esperado else "")
        )


if __name__ == "__main__":
    main()
