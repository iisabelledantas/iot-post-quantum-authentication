"""
executar_experimento_acumulo.py — Fase 8: roda uma combinação (mecanismo ×
cenário) da matriz de experimentos formal contra o ESP32 real.

Diferença importante em relação a `executar_rodada_metricas.py` (Fase 7):
aquele script publica o próximo comando só DEPOIS de receber a confirmação
do anterior (ou estourar o timeout) -- então nunca testa de verdade o que a
hipótese do artigo pede. Aqui os comandos são publicados em um CALENDÁRIO
FIXO (a cada `--intervalo-ms`), sem esperar a confirmação do anterior antes
de publicar o próximo. A latência de cada comando continua sendo medida do
PRÓPRIO publish até a PRÓPRIA confirmação (correlacionado por `seq`) -- um
acúmulo real de espera aparece como latência CRESCENTE ao longo da rodada
no cenário "sequencia", não só como uma média maior.

Dois cenários (roteiro da Fase 8):
  isolado   -- intervalo longo (ex.: 3000 ms), bem acima de qualquer round-trip
               observado, para que cada comando seja processado isoladamente.
  sequencia -- intervalo curto (ex.: 50 ms ou 10 ms), para observar acúmulo.

ATENÇÃO (honestidade sobre o que isto mede): nas rodadas de 50 comandos da
Fase 7, a latência de rede sozinha já variou de ~43 ms a ~2520 ms (ver
`docs/notas_instrumentacao_metricas.md`) -- bem maior que o tempo de verificação criptográfica
de qualquer mecanismo (0,7-24 ms). Um intervalo "curto" do tamanho do tempo
de verificação (dezenas de ms) é, portanto, MUITO menor que o round-trip
típico nesta rede -- o que significa que o cenário "sequencia" tende a
estressar sobretudo a pilha de rede/MQTT/Wi-Fi e o processamento
sequencial do `loop()` do ESP32, não isoladamente o custo da criptografia.
Isso não invalida o experimento (é exatamente o comportamento ponta a ponta
que o artigo quer caracterizar), mas a interpretação na Fase 9 precisa
deixar essa ressalva explícita, em vez de atribuir toda a diferença entre
mecanismos só ao tempo de verificação.

Pré-requisito: a placa gravada com o MECANISMO_AUTH pedido e RECÉM-REINICIADA.

Uso:
    python3 executar_experimento_acumulo.py hmac isolado --host <IP> --repeticoes 200
    python3 executar_experimento_acumulo.py hmac sequencia --host <IP> --repeticoes 150 --intervalo-ms 50
    python3 executar_experimento_acumulo.py mldsa44 sequencia --host <IP> --repeticoes 100 --intervalo-ms 10
    python3 executar_experimento_acumulo.py falcon512 isolado --host <IP> --repeticoes 200
    python3 executar_experimento_acumulo.py xmss sequencia --host <IP> --repeticoes 200 --intervalo-ms 50

Cada rodada grava:
  - `dados/acumulo_<mecanismo>_<cenario>_<timestamp>.csv` (uma linha por comando)
  - uma linha em `dados/acumulo_condicoes_rodadas.csv` (metadados da rodada:
    mecanismo, cenário, intervalo, repetições, host, início, fim, observações
    -- preencha `--observacoes` com rede/horário/qualquer coisa relevante)
  - uma linha agregada em `dados/acumulo_resultados_agregados.csv` (mediana,
    p95, proporção sem resposta -- e, para o cenário "sequencia", a latência
    do primeiro terço vs. do último terço da rodada, para checar acúmulo)
"""

from __future__ import annotations

import argparse
import csv
import json
import ssl
import statistics
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import paho.mqtt.client as mqtt
from sessao_experimental import Inscricoes, CAMPOS_TEMPOS, registrar_ambiente, argumentos_ambiente

from executar_rodada_metricas import CA_FILE, TOPICO_COMANDOS, TOPICO_METRICAS, TOPICO_STATUS, _payload_legitimo
from executar_rodada_metricas import _indice_xmss

DADOS = Path(__file__).parent / "dados"
CAMPOS_CSV = [
    "rodada_id", "mecanismo", "cenario", "sequencia", "tamanho_msg",
    "tempo_verificacao_us", "heap_min", "pilha_pico",
    "latencia_ms", "resultado", "motivo",
    "publicado_monotonic_s", "ack_monotonic_s", "metricas_monotonic_s", "intervalo_real_ms",
    *CAMPOS_TEMPOS,
]
CAMPOS_CONDICOES = [
    "rodada_id", "mecanismo", "cenario", "intervalo_ms", "repeticoes",
    "host", "inicio_utc", "fim_utc", "versao_firmware", "observacoes",
]
CAMPOS_AGREGADOS = [
    "rodada_id", "mecanismo", "cenario", "intervalo_ms", "repeticoes",
    "sem_resposta", "proporcao_sem_resposta",
    "mediana_latencia_ms", "p95_latencia_ms",
    "mediana_primeiro_terco_ms", "mediana_ultimo_terco_ms",
]


def executar(
    nome_mecanismo: str, cenario: str, host: str, port: int,
    sequencia_inicial: int, repeticoes: int, intervalo_ms: float,
    espera_cauda_s: float, rodada_id: str | None = None,
) -> tuple[list[dict], dict]:
    sequencias = [sequencia_inicial + i for i in range(repeticoes)]
    # pré-assina TODOS os payloads antes de iniciar o calendário de publish --
    # especialmente importante para XMSS, que recalcula a árvore no PC, para
    # que o tempo de assinatura não altere o intervalo entre publicações.
    payloads = {seq: _payload_legitimo(nome_mecanismo, seq) for seq in sequencias}

    status_por_seq: dict[int, tuple[float, dict]] = {}
    metricas_por_seq: dict[int, dict] = {}

    def ao_mensagem(client, userdata, msg):
        try:
            dados = json.loads(msg.payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return
        try:
            seq = int(dados.get("seq", -1))
        except (TypeError, ValueError):
            return
        agora = time.monotonic()
        dados["_recebido_em"] = agora
        if msg.topic == TOPICO_STATUS and seq not in status_por_seq:
            status_por_seq[seq] = (agora, dados)
        elif msg.topic == TOPICO_METRICAS and seq not in metricas_por_seq:
            metricas_por_seq[seq] = dados

    cliente = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"acumulo-{nome_mecanismo}-{cenario}")
    cliente.tls_set(ca_certs=str(CA_FILE), tls_version=ssl.PROTOCOL_TLS_CLIENT)
    inscricoes = Inscricoes(cliente, [TOPICO_STATUS, TOPICO_METRICAS])
    cliente.on_message = ao_mensagem
    cliente.connect(host, port, keepalive=30)
    cliente.loop_start()

    rodada_id = rodada_id or uuid.uuid4().hex
    inicio_utc = datetime.now(timezone.utc).isoformat()
    publicado_em: dict[int, float] = {}
    try:
        inscricoes.aguardar()
        inicio = time.monotonic()
        for i, seq in enumerate(sequencias):
            alvo = inicio + i * (intervalo_ms / 1000)
            espera = alvo - time.monotonic()
            if espera > 0:
                time.sleep(espera)
            publicado_em[seq] = time.monotonic()
            inscricoes.publicar(cliente, TOPICO_COMANDOS, payloads[seq])
        # cauda: tempo extra depois do ultimo publish para confirmacoes atrasadas chegarem
        time.sleep(espera_cauda_s)
        if inscricoes.desconectado:
            raise RuntimeError("Conexão interrompida durante a coleta")
    finally:
        cliente.loop_stop()
        cliente.disconnect()
    fim_utc = datetime.now(timezone.utc).isoformat()

    linhas = []
    anterior = None
    for seq in sequencias:
        status = status_por_seq.get(seq)
        metricas = metricas_por_seq.get(seq)
        latencia_ms = round((status[0] - publicado_em[seq]) * 1000, 3) if status else None
        linhas.append({
            "rodada_id": rodada_id,
            "mecanismo": nome_mecanismo,
            "cenario": cenario,
            "sequencia": seq,
            "tamanho_msg": metricas.get("tamanho_msg") if metricas else len(payloads[seq]),
            "tempo_verificacao_us": metricas.get("tempo_verificacao_us") if metricas else None,
            "heap_min": metricas.get("heap_min") if metricas else None,
            "pilha_pico": metricas.get("pilha_pico") if metricas else None,
            "latencia_ms": latencia_ms,
            "resultado": status[1].get("resultado") if status else "sem_resposta",
            "motivo": status[1].get("detalhe") if status else "timeout_aguardando_confirmacao",
            "publicado_monotonic_s": publicado_em[seq],
            "ack_monotonic_s": status[0] if status else None,
            "metricas_monotonic_s": metricas.get('_recebido_em') if metricas else None,
            "intervalo_real_ms": (publicado_em[seq]-anterior)*1000 if anterior is not None else None,
            **{k: metricas.get(k) if metricas else None for k in CAMPOS_TEMPOS},
        })
        anterior = publicado_em[seq]

    condicoes = {
        "rodada_id": rodada_id, "mecanismo": nome_mecanismo, "cenario": cenario,
        "intervalo_ms": intervalo_ms, "repeticoes": repeticoes, "host": host,
        "inicio_utc": inicio_utc, "fim_utc": fim_utc,
    }
    return linhas, condicoes


def agregar(linhas: list[dict]) -> dict:
    latencias = [l["latencia_ms"] for l in linhas if l["latencia_ms"] is not None]
    sem_resposta = sum(1 for l in linhas if l["resultado"] == "sem_resposta")
    terco = max(1, len(linhas) // 3)
    lat_primeiro = [l["latencia_ms"] for l in linhas[:terco] if l["latencia_ms"] is not None]
    lat_ultimo = [l["latencia_ms"] for l in linhas[-terco:] if l["latencia_ms"] is not None]
    return {
        "sem_resposta": sem_resposta,
        "proporcao_sem_resposta": round(sem_resposta / len(linhas), 4) if linhas else None,
        "mediana_latencia_ms": round(statistics.median(latencias), 3) if latencias else None,
        "p95_latencia_ms": (
            round(statistics.quantiles(latencias, n=100)[94], 3)
            if len(latencias) >= 2 else (latencias[0] if latencias else None)
        ),
        "mediana_primeiro_terco_ms": round(statistics.median(lat_primeiro), 3) if lat_primeiro else None,
        "mediana_ultimo_terco_ms": round(statistics.median(lat_ultimo), 3) if lat_ultimo else None,
    }


def _anexar_csv(caminho: Path, campos: list[str], linha: dict) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    novo = not caminho.exists()
    with caminho.open("a", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=campos)
        if novo:
            escritor.writeheader()
        escritor.writerow(linha)


def _registrar_consumo_xmss(
    rodada_id: str, cenario: str, inicio: int | None, fim: int | None,
) -> None:
    if inicio is None or fim is None:
        return
    _anexar_csv(
        DADOS / "xmss_consumo_indices.csv",
        ["rodada_id", "tipo_coleta", "cenario", "indice_inicial",
         "indice_final_exclusivo", "assinaturas_reservadas"],
        {"rodada_id": rodada_id, "tipo_coleta": "acumulo", "cenario": cenario,
         "indice_inicial": inicio, "indice_final_exclusivo": fim,
         "assinaturas_reservadas": fim - inicio},
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Fase 8: roda uma combinação mecanismo x cenário da matriz de experimentos.")
    ap.add_argument("mecanismo", choices=("hmac", "ed25519", "mldsa44", "falcon512", "xmss"))
    ap.add_argument("cenario", choices=("isolado", "sequencia"))
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=8883)
    ap.add_argument("--sequencia-inicial", type=int, default=1)
    ap.add_argument("--repeticoes", type=int, default=200)
    ap.add_argument("--intervalo-ms", type=float, default=None,
                     help="Padrão: 3000 ms para 'isolado', 50 ms para 'sequencia'.")
    ap.add_argument("--espera-cauda", type=float, default=60.0,
                     help="Segundos de espera após o último publish, para confirmações atrasadas chegarem.")
    ap.add_argument("--observacoes", default="", help="Rede/horário/qualquer coisa relevante para o registro de condições.")
    ap.add_argument("--diretorio-saida", type=Path, default=DADOS,
                    help="Diretorio dos CSVs e agregados; usar separado por sessao e tipo de coleta.")
    argumentos_ambiente(ap)
    a = ap.parse_args()

    if a.tipo_coleta == "diagnostico" and a.diretorio_saida.resolve() == DADOS.resolve():
        ap.error("Diagnostico exige --diretorio-saida separado dos dados historicos.")
    if not CA_FILE.is_file():
        ap.error(f"Certificado CA não encontrado: {CA_FILE}")

    intervalo_ms = a.intervalo_ms
    if intervalo_ms is None:
        intervalo_ms = 3000.0 if a.cenario == "isolado" else 50.0

    indice_xmss_inicio = _indice_xmss() if a.mecanismo == "xmss" else None
    rodada_id = uuid.uuid4().hex
    try:
        linhas, condicoes = executar(
            a.mecanismo, a.cenario, a.host, a.port, a.sequencia_inicial,
            a.repeticoes, intervalo_ms, a.espera_cauda, rodada_id,
        )
    finally:
        _registrar_consumo_xmss(
            rodada_id, a.cenario, indice_xmss_inicio,
            _indice_xmss() if a.mecanismo == "xmss" else None,
        )
    condicoes["observacoes"] = a.observacoes
    condicoes["versao_firmware"] = a.versao_firmware

    saida = a.diretorio_saida
    csv_rodada = saida / f"acumulo_{a.mecanismo}_{a.cenario}_{int(time.time())}.csv"
    csv_rodada.parent.mkdir(parents=True, exist_ok=True)
    with csv_rodada.open("w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=CAMPOS_CSV)
        escritor.writeheader()
        for linha in linhas:
            escritor.writerow(linha)

    registrar_ambiente(csv_rodada, a, indice_xmss_inicio, _indice_xmss() if a.mecanismo == "xmss" else None)
    _anexar_csv(saida / "acumulo_condicoes_rodadas.csv", CAMPOS_CONDICOES, condicoes)

    agregados = agregar(linhas)
    agregados_linha = {
        "rodada_id": condicoes["rodada_id"], "mecanismo": a.mecanismo, "cenario": a.cenario,
        "intervalo_ms": intervalo_ms, "repeticoes": a.repeticoes, **agregados,
    }
    _anexar_csv(saida / "acumulo_resultados_agregados.csv", CAMPOS_AGREGADOS, agregados_linha)

    print(f"CSV por comando: {csv_rodada}")
    print(
        f"Rodada ({a.mecanismo}/{a.cenario}, intervalo={intervalo_ms}ms, "
        f"{a.repeticoes} comandos): mediana={agregados['mediana_latencia_ms']} ms  "
        f"p95={agregados['p95_latencia_ms']} ms  "
        f"sem_resposta={agregados['sem_resposta']}/{a.repeticoes} ({agregados['proporcao_sem_resposta']})"
    )
    if a.cenario == "sequencia":
        print(
            f"Acúmulo? mediana 1º terço={agregados['mediana_primeiro_terco_ms']} ms  "
            f"vs. mediana último terço={agregados['mediana_ultimo_terco_ms']} ms "
            f"(se o último terço for bem maior, é sinal de acúmulo de espera)"
        )
    print(f"Condições anexadas em: {saida / 'acumulo_condicoes_rodadas.csv'}")
    print(f"Agregado anexado em: {saida / 'acumulo_resultados_agregados.csv'}")


if __name__ == "__main__":
    main()
