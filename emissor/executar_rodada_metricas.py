"""
executar_rodada_metricas.py — Fase 7: roda N comandos legítimos contra o
ESP32 real, mede a latência de confirmação no PC e agrega as métricas que o
firmware publica por comando (tempo de verificação, heap mínimo, pico de
pilha, tamanho da mensagem).

Pré-requisito: a placa precisa estar gravada com o MECANISMO_AUTH pedido e
RECÉM-REINICIADA (ela espera sequência > 0). Reinicie a placa entre rodadas
de mecanismos diferentes -- esp_get_minimum_free_heap_size() reflete o heap
mínimo desde o boot, então só assim o heap mínimo medido isola o custo do
mecanismo desta rodada (ver roteiro da Fase 7, "possíveis dificuldades").

Uso:
    python3 executar_rodada_metricas.py hmac --host <IP> --repeticoes 50
    python3 executar_rodada_metricas.py falcon512 --host <IP> --repeticoes 50
    python3 executar_rodada_metricas.py xmss --host <IP> --repeticoes 50

Formato de registro (uma linha por comando, CSV):
    mecanismo, sequencia, tamanho_msg, tempo_verificacao_us, heap_min,
    pilha_pico, latencia_ms, resultado, motivo

- `tamanho_msg`, `tempo_verificacao_us`, `heap_min`, `pilha_pico` vêm do
  tópico `metricas/esp32-teste`, publicado pelo ESP32 (ver
  `firmware/esp32_autenticador_mqtt/esp32_autenticador_mqtt.ino`).
- `latencia_ms` é medida aqui no PC: do instante do publish do comando até a
  confirmação correspondente (mesmo `seq`) chegar em `status/esp32-teste`,
  com timeout configurável contado como "sem resposta".

Ao final, imprime e grava em um segundo CSV (agregado) a mediana, o
percentil 95 e a proporção de comandos sem resposta da rodada -- exatamente
os três números que o roteiro da Fase 7 pede como entregável do emissor.

Este script só mede o que o roteiro pede medir; não afirma nada sobre a
ordem de grandeza esperada (HMAC mais rápido, Ed25519 intermediário,
ML-DSA-44 mais lento) -- isso é o que os números medidos devem, ou não,
confirmar, e cabe à análise da Fase 9, não a este script.
"""

from __future__ import annotations

import argparse
import csv
import json
import queue
import ssl
import statistics
import time
import uuid
from pathlib import Path

import paho.mqtt.client as mqtt
from sessao_experimental import Inscricoes, CAMPOS_TEMPOS, registrar_ambiente, argumentos_ambiente

from matriz_ataques import canonico
from mecanismos import autenticar

ROOT = Path(__file__).resolve().parent.parent
CA_FILE = ROOT / "mosquitto" / "certs" / "ca.crt"
PASTA_CHAVES = Path(__file__).parent / "keys"
TOPICO_COMANDOS = "comandos/esp32-teste"
TOPICO_STATUS = "status/esp32-teste"
TOPICO_METRICAS = "metricas/esp32-teste"

CAMPOS_CSV = [
    "rodada_id", "mecanismo", "sequencia", "tamanho_msg",
    "tempo_verificacao_us", "heap_min", "pilha_pico",
    "latencia_ms", "resultado", "motivo",
    "publicado_monotonic_s", "ack_monotonic_s", "metricas_monotonic_s", "intervalo_real_ms",
    *CAMPOS_TEMPOS,
]


def _payload_legitimo(nome_mecanismo: str, sequencia: int) -> bytes:
    acao = "ligar" if sequencia % 2 else "desligar"
    payload_canon = canonico(acao, sequencia)
    # autenticar(): mesmo resultado para HMAC/Ed25519/ML-DSA-44; no XMSS
    # persiste o índice antes de assinar (nunca reutiliza).
    mac = autenticar(nome_mecanismo, PASTA_CHAVES, payload_canon)
    return json.dumps(
        {"acao": acao, "seq": sequencia, "mac": mac.hex()}, separators=(",", ":")
    ).encode("ascii")


def _indice_xmss() -> int | None:
    if not (PASTA_CHAVES / "xmss_privada.bin").is_file():
        return None
    from estado_xmss import status

    return status(PASTA_CHAVES / "xmss_privada.bin").proximo_indice


def _registrar_consumo_xmss(rodada_id: str, inicio: int | None, fim: int | None) -> None:
    if inicio is None or fim is None:
        return
    caminho = Path(__file__).parent / "dados" / "xmss_consumo_indices.csv"
    novo = not caminho.exists()
    with caminho.open("a", newline="", encoding="utf-8") as arquivo:
        campos = ["rodada_id", "tipo_coleta", "cenario", "indice_inicial",
                  "indice_final_exclusivo", "assinaturas_reservadas"]
        escritor = csv.DictWriter(arquivo, fieldnames=campos)
        if novo:
            escritor.writeheader()
        escritor.writerow({"rodada_id": rodada_id, "tipo_coleta": "metricas",
                           "cenario": "isolado", "indice_inicial": inicio,
                           "indice_final_exclusivo": fim,
                           "assinaturas_reservadas": fim - inicio})


def executar(
    nome_mecanismo: str, host: str, port: int, sequencia_inicial: int,
    repeticoes: int, intervalo_ms: float, timeout: float, csv_saida: Path,
) -> list[dict]:
    status_fila: "queue.Queue[dict]" = queue.Queue()
    metricas_fila: "queue.Queue[dict]" = queue.Queue()

    def ao_mensagem(client, userdata, msg):
        try:
            dados = json.loads(msg.payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return
        dados["_recebido_em"] = time.monotonic()
        if msg.topic == TOPICO_STATUS:
            status_fila.put(dados)
        elif msg.topic == TOPICO_METRICAS:
            metricas_fila.put(dados)

    # XMSS recalcula a árvore na assinatura no host. Reserve os índices e
    # pré-assine antes de iniciar os envios para preservar a cadência medida.
    payloads_xmss = (
        [
            _payload_legitimo(nome_mecanismo, sequencia_inicial + i)
            for i in range(repeticoes)
        ]
        if nome_mecanismo == "xmss" else None
    )

    cliente = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"rodada-{nome_mecanismo}")
    cliente.tls_set(ca_certs=str(CA_FILE), tls_version=ssl.PROTOCOL_TLS_CLIENT)
    inscricoes = Inscricoes(cliente, [TOPICO_STATUS, TOPICO_METRICAS])
    cliente.on_message = ao_mensagem
    cliente.connect(host, port, keepalive=30)
    cliente.loop_start()

    rodada_id = uuid.uuid4().hex
    linhas: list[dict] = []
    anterior = None
    try:
        inscricoes.aguardar()
        for i in range(repeticoes):
            sequencia = sequencia_inicial + i
            payload = (
                payloads_xmss[i] if payloads_xmss is not None
                else _payload_legitimo(nome_mecanismo, sequencia)
            )
            while not status_fila.empty():
                status_fila.get_nowait()
            while not metricas_fila.empty():
                metricas_fila.get_nowait()

            enviado_em = time.monotonic()
            inscricoes.publicar(cliente, TOPICO_COMANDOS, payload)

            status = None
            metricas = None
            prazo = time.monotonic() + timeout
            while time.monotonic() < prazo and (status is None or metricas is None):
                restante = prazo - time.monotonic()
                if restante <= 0:
                    break
                try:
                    if status is None:
                        r = status_fila.get(timeout=min(restante, 0.2))
                        if int(r.get("seq", -1)) == sequencia:
                            status = r
                except queue.Empty:
                    pass
                try:
                    if metricas is None:
                        m = metricas_fila.get(timeout=min(restante, 0.2))
                        if int(m.get("seq", -1)) == sequencia:
                            metricas = m
                except queue.Empty:
                    pass
            latencia_ms = None
            if status is not None:
                latencia_ms = round((status["_recebido_em"] - enviado_em) * 1000, 3)

            linha = {
                "rodada_id": rodada_id,
                "mecanismo": nome_mecanismo,
                "sequencia": sequencia,
                "tamanho_msg": metricas.get("tamanho_msg") if metricas else len(payload),
                "tempo_verificacao_us": metricas.get("tempo_verificacao_us") if metricas else None,
                "heap_min": metricas.get("heap_min") if metricas else None,
                "pilha_pico": metricas.get("pilha_pico") if metricas else None,
                "latencia_ms": latencia_ms,
                "resultado": status.get("resultado") if status else "sem_resposta",
                "motivo": status.get("detalhe") if status else "timeout_aguardando_confirmacao",
            }
            linha.update(publicado_monotonic_s=enviado_em,
                         ack_monotonic_s=status.get('_recebido_em') if status else None,
                         metricas_monotonic_s=metricas.get('_recebido_em') if metricas else None,
                         intervalo_real_ms=(enviado_em-anterior)*1000 if anterior is not None else None)
            linha.update({k: metricas.get(k) if metricas else None for k in CAMPOS_TEMPOS})
            anterior = enviado_em
            linhas.append(linha)
            print(
                f"seq={sequencia:<5} resultado={linha['resultado']:<10} "
                f"latencia_ms={linha['latencia_ms']} "
                f"tempo_verificacao_us={linha['tempo_verificacao_us']} "
                f"heap_min={linha['heap_min']} pilha_pico={linha['pilha_pico']}"
            )
            if intervalo_ms > 0 and i < repeticoes - 1:
                time.sleep(intervalo_ms / 1000)
        if inscricoes.desconectado:
            raise RuntimeError("Conexão interrompida durante a coleta")
    finally:
        cliente.loop_stop()
        cliente.disconnect()

    csv_saida.parent.mkdir(parents=True, exist_ok=True)
    with csv_saida.open("w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=CAMPOS_CSV)
        escritor.writeheader()
        for linha in linhas:
            escritor.writerow(linha)

    return linhas


def agregar(linhas: list[dict]) -> dict:
    latencias = [l["latencia_ms"] for l in linhas if l["latencia_ms"] is not None]
    sem_resposta = sum(1 for l in linhas if l["resultado"] == "sem_resposta")
    agregados = {
        "total": len(linhas),
        "sem_resposta": sem_resposta,
        "proporcao_sem_resposta": round(sem_resposta / len(linhas), 4) if linhas else None,
        "mediana_latencia_ms": round(statistics.median(latencias), 3) if latencias else None,
        "p95_latencia_ms": (
            round(statistics.quantiles(latencias, n=100)[94], 3)
            if len(latencias) >= 2 else (latencias[0] if latencias else None)
        ),
    }
    return agregados


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Fase 7: roda N comandos legítimos contra o ESP32 real e agrega latência/métricas por rodada."
    )
    ap.add_argument("mecanismo", choices=("hmac", "ed25519", "mldsa44", "falcon512", "xmss"))
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=8883)
    ap.add_argument("--sequencia-inicial", type=int, default=1)
    ap.add_argument("--repeticoes", type=int, default=50)
    ap.add_argument("--intervalo-ms", type=float, default=1000.0,
                     help="Pausa entre comandos. Use um valor baixo para testar acumulo de espera (Fase 8).")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--csv", type=Path, default=None)
    argumentos_ambiente(ap)
    a = ap.parse_args()

    if not CA_FILE.is_file():
        ap.error(f"Certificado CA não encontrado: {CA_FILE}")

    csv_saida = a.csv or (
        Path(__file__).parent / "dados" / f"metricas_{a.mecanismo}_{int(time.time())}.csv"
    )
    indice_xmss_inicio = _indice_xmss() if a.mecanismo == "xmss" else None
    try:
        linhas = executar(
            a.mecanismo, a.host, a.port, a.sequencia_inicial, a.repeticoes,
            a.intervalo_ms, a.timeout, csv_saida,
        )
    finally:
        if a.mecanismo == "xmss":
            _registrar_consumo_xmss(
                csv_saida.name, indice_xmss_inicio, _indice_xmss()
            )
    registrar_ambiente(csv_saida, a, indice_xmss_inicio, _indice_xmss() if a.mecanismo == "xmss" else None)
    agregados = agregar(linhas)
    print(f"\nCSV por comando: {csv_saida}")
    print(
        f"Rodada ({a.mecanismo}, {agregados['total']} comandos): "
        f"mediana={agregados['mediana_latencia_ms']} ms  "
        f"p95={agregados['p95_latencia_ms']} ms  "
        f"sem_resposta={agregados['sem_resposta']}/{agregados['total']} "
        f"({agregados['proporcao_sem_resposta']})"
    )

    csv_agregado = csv_saida.parent / "metricas_agregadas.csv"
    novo = not csv_agregado.exists()
    with csv_agregado.open("a", newline="", encoding="utf-8") as arquivo:
        campos = ["rodada_csv", "mecanismo", "total", "sem_resposta",
                  "proporcao_sem_resposta", "mediana_latencia_ms", "p95_latencia_ms"]
        escritor = csv.DictWriter(arquivo, fieldnames=campos)
        if novo:
            escritor.writeheader()
        escritor.writerow({"rodada_csv": csv_saida.name, "mecanismo": a.mecanismo, **agregados})
    print(f"Agregado também anexado em: {csv_agregado}")


if __name__ == "__main__":
    main()
