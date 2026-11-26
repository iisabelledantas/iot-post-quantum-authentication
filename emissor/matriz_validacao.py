"""
matriz_validacao.py — Matriz de validação: 12 combinações (3 mecanismos × 4 cenários).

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

from dataclasses import dataclass
from pathlib import Path

from gerar_chaves import gerar_par_ed25519, gerar_par_mldsa44, gerar_segredo_hmac
from mecanismos import MECANISMOS, autenticar
from protocolo import Comando, OPERACAO_DESLIGAR, OPERACAO_LIGAR, empacotar_envelope

PASTA_CHAVES_PADRAO = Path(__file__).parent / "keys"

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

DEVICE_ID_TESTE = 1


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
    pasta_chaves: Path = PASTA_CHAVES_PADRAO, device_id: int = DEVICE_ID_TESTE
) -> list[CasoTeste]:
    """Monta as 12 combinações (3 mecanismos × 4 cenários), nessa ordem."""
    casos: list[CasoTeste] = []
    sequencia = 1000  # intervalo reservado para a matriz de validação, longe
    # das sequências usadas pelos testes de ponta a ponta/autenticação

    for nome_mecanismo in ("hmac", "ed25519", "mldsa44"):
        mecanismo = MECANISMOS[nome_mecanismo]

        # 1) legitimo --------------------------------------------------
        seq_legitimo = sequencia
        sequencia += 1
        comando_legitimo = Comando(
            device_id=device_id, operacao=OPERACAO_LIGAR, sequencia=seq_legitimo
        )
        assinatura_legitima = autenticar(nome_mecanismo, pasta_chaves, comando_legitimo.empacotar())
        envelope_legitimo = empacotar_envelope(comando_legitimo, assinatura_legitima)
        caso_legitimo = CasoTeste(
            mecanismo=nome_mecanismo,
            cenario=CENARIO_LEGITIMO,
            device_id=device_id,
            sequencia=seq_legitimo,
            envelope=envelope_legitimo,
            resultado_esperado=RESULTADO_ACEITO,
            motivo_esperado=None,
        )
        casos.append(caso_legitimo)

        # 2) adulterado --------------------------------------------------
        # payload próprio (sequência diferente), assinado corretamente e
        # depois alterado -- a assinatura deixa de corresponder ao payload.
        seq_adulterado = sequencia
        sequencia += 1
        comando_adulterado = Comando(
            device_id=device_id, operacao=OPERACAO_LIGAR, sequencia=seq_adulterado
        )
        assinatura_adulterada = autenticar(
            nome_mecanismo, pasta_chaves, comando_adulterado.empacotar()
        )
        payload_original = comando_adulterado.empacotar()
        payload_alterado = _flip_um_byte(payload_original, indice=0)  # mexe no device_id
        envelope_adulterado = payload_alterado + assinatura_adulterada
        casos.append(
            CasoTeste(
                mecanismo=nome_mecanismo,
                cenario=CENARIO_ADULTERADO,
                device_id=device_id,
                sequencia=seq_adulterado,
                envelope=envelope_adulterado,
                resultado_esperado=RESULTADO_REJEITADO,
                motivo_esperado=MOTIVO_ASSINATURA_INVALIDA,
            )
        )

        # 3) chave_nao_autorizada ----------------------------------------
        seq_chave_errada = sequencia
        sequencia += 1
        comando_chave_errada = Comando(
            device_id=device_id, operacao=OPERACAO_LIGAR, sequencia=seq_chave_errada
        )
        chave_errada = _gerar_chave_nao_autorizada(nome_mecanismo)
        assinatura_chave_errada = mecanismo.assinar(chave_errada, comando_chave_errada.empacotar())
        envelope_chave_errada = empacotar_envelope(comando_chave_errada, assinatura_chave_errada)
        casos.append(
            CasoTeste(
                mecanismo=nome_mecanismo,
                cenario=CENARIO_CHAVE_NAO_AUTORIZADA,
                device_id=device_id,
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
                device_id=device_id,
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
