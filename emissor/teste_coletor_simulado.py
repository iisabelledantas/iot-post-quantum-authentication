"""
teste_coletor_simulado.py — Testa o coletor com eventos SIMULADOS (sem MQTT,
sem placa), sobre os 12 casos da matriz de validação.

Por que simulado: o firmware (Fase 4/5 do roteiro) ainda não verifica
assinatura/MAC nem número de sequência -- só o `dispositivo_simulado.py`
existe, e ele aceita qualquer coisa (não valida autenticidade, de
propósito; ver `protocolo.Comando.desempacotar_prefixo`). Então ainda não
é possível observar de verdade uma rejeição por "assinatura_invalida" ou
por replay. Isso será feito na tarefa seguinte do cronograma
("Automatizar os casos de validação e a coleta" / "Registrar os 12
resultados"), quando o firmware da Larissa estiver pronto.

Por enquanto, este script apenas valida que o COLETOR funciona
corretamente com os três tipos de evento (envio, confirmação, timeout),
simulando:
  - confirmação (status=executado) para os 3 casos "legitimo"
    (são os únicos em que não há nada de errado no envelope -- um
    dispositivo simulado "ingênuo" os aceitaria sem problema);
  - timeout (sem_resposta) para os outros 9 casos -- não porque sabemos
    que o firmware real vai rejeitá-los, mas porque, sem verificação de
    assinatura/replay implementada, não há como simular honestamente uma
    rejeição específica sem inventar um comportamento que não existe.

Isso NÃO é uma afirmação de que o sistema completo vai se comportar assim
-- é só uma validação de que `coletor.py` registra e salva os três tipos
de evento corretamente, com o CSV resultante pronto para ser preenchido
com dados REAIS assim que o firmware estiver pronto.
"""

from __future__ import annotations

from pathlib import Path

from coletor import STATUS_CONFIRMADO, STATUS_TIMEOUT, ColetorResultados
from matriz_validacao import CENARIO_LEGITIMO, montar_matriz

CAMINHO_CSV = Path(__file__).parent / "dados" / "matriz_resultados_simulado.csv"
RODADA_ID = "simulada-001"


def main() -> None:
    casos = montar_matriz()
    assert len(casos) == 12, f"esperado 12 casos na matriz, obtido {len(casos)}"

    coletor = ColetorResultados()

    print("1) Registrando envio dos 12 casos...")
    for caso in casos:
        coletor.registrar_envio(caso, RODADA_ID)
    assert len(coletor.pendentes()) == 12, "todos os 12 deveriam estar pendentes após o envio"
    print("   OK: 12 envios registrados, 12 pendentes.\n")

    print("2) Simulando confirmação para os casos 'legitimo' (3 casos)...")
    confirmados = 0
    for caso in casos:
        if caso.cenario == CENARIO_LEGITIMO:
            coletor.registrar_confirmacao(
                RODADA_ID, caso.mecanismo, caso.cenario, caso.device_id,
                caso.sequencia, resultado_observado="aceito"
            )
            confirmados += 1
    assert confirmados == 3, f"esperado 3 confirmações, obtido {confirmados}"
    print(f"   OK: {confirmados} confirmações registradas.\n")

    print("3) Simulando timeout para os outros 9 casos...")
    timeouts = 0
    for caso in casos:
        if caso.cenario != CENARIO_LEGITIMO:
            coletor.registrar_timeout(RODADA_ID, caso.mecanismo, caso.cenario,
                                      caso.device_id, caso.sequencia)
            timeouts += 1
    assert timeouts == 9, f"esperado 9 timeouts, obtido {timeouts}"
    print(f"   OK: {timeouts} timeouts registrados.\n")

    assert len(coletor.pendentes()) == 0, "nenhum caso deveria continuar pendente"

    print("4) Conferindo as linhas acumuladas antes de salvar...")
    linhas = coletor.linhas()
    assert len(linhas) == 12, f"esperado 12 linhas, obtido {len(linhas)}"
    assert {linha["rodada_id"] for linha in linhas} == {RODADA_ID}
    assert len({linha["caso_id"] for linha in linhas}) == 12
    n_confirmado = sum(1 for linha in linhas if linha["resultado_observado"] == "aceito")
    n_timeout = sum(1 for linha in linhas if linha["resultado_observado"] == "sem_resposta")
    assert n_confirmado == 3, f"esperado 3 linhas com resultado 'aceito', obtido {n_confirmado}"
    assert n_timeout == 9, f"esperado 9 linhas com resultado 'sem_resposta', obtido {n_timeout}"
    for linha in linhas:
        if linha["resultado_observado"] == "aceito":
            assert linha["latencia_ms"] != "", "linha confirmada deveria ter latencia_ms preenchida"
        else:
            assert linha["latencia_ms"] == "", "linha em timeout não deveria ter latencia_ms"
    print(f"   OK: {n_confirmado} confirmadas, {n_timeout} em timeout, latências coerentes.\n")

    print(f"5) Salvando CSV em {CAMINHO_CSV}...")
    coletor.salvar_csv(CAMINHO_CSV)
    assert CAMINHO_CSV.exists(), "CSV não foi criado"
    conteudo = CAMINHO_CSV.read_text(encoding="utf-8").strip().splitlines()
    assert len(conteudo) == 13, f"esperado 1 cabeçalho + 12 linhas (13 no total), obtido {len(conteudo)}"
    print(f"   OK: CSV criado com {len(conteudo) - 1} linhas de dados + cabeçalho.\n")

    print("6) Conferindo rodadas com a mesma sequência/dispositivo...")
    repetido = casos[0]
    probe = ColetorResultados()
    probe.registrar_envio(repetido, "rodada-A")
    probe.registrar_envio(repetido, "rodada-B")
    probe.registrar_confirmacao("rodada-A", repetido.mecanismo, repetido.cenario,
                                repetido.device_id, repetido.sequencia, "aceito")
    probe.registrar_timeout("rodada-B", repetido.mecanismo, repetido.cenario,
                            repetido.device_id, repetido.sequencia)
    assert {r["rodada_id"] for r in probe.linhas()} == {"rodada-A", "rodada-B"}
    assert sorted(r["resultado_observado"] for r in probe.linhas()) == ["aceito", "sem_resposta"]
    print("   OK: confirmação e timeout ficaram associados à rodada correta.\n")

    print("Teste do coletor (simulado) concluído com sucesso: 12/12 casos.")


if __name__ == "__main__":
    main()
