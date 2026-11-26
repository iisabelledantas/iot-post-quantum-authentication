"""
executar_matriz_hmac.py — Envia a matriz HMAC à placa REAL (MQTT/TLS) e grava o CSV.

Pré-requisitos:
  - Mosquitto TLS no ar (mosquitto_tls.conf) e ESP32 conectado a ele;
  - ESP32 RECÉM-REINICIADO (ele espera a sequência 1; use --sequencia-inicial
    se a placa já estiver em outra);
  - `pip install -r requirements.txt`.

Uso:
    python3 executar_matriz_hmac.py --host 172.20.10.3

Nada aqui é simulado: o resultado observado é o JSON que o ESP32 publica em
`status/esp32-teste`. Sem resposta dentro do prazo, o caso vira timeout.
Sai com código 1 se algum observado divergir do esperado.
"""

from __future__ import annotations

import argparse
import json
import queue
import ssl
import sys
import uuid
from pathlib import Path

import paho.mqtt.client as mqtt

from coletor import ColetorResultados
from matriz_firmware_hmac import CasoFirmware, montar_casos_hmac
from matriz_validacao import CasoTeste

ROOT = Path(__file__).resolve().parent.parent
CA_FILE = ROOT / "mosquitto" / "certs" / "ca.crt"
TOPICO_COMANDOS = "comandos/esp32-teste"
TOPICO_STATUS = "status/esp32-teste"
CSV_PADRAO = Path(__file__).parent / "dados" / "matriz_resultados_hmac_real.csv"


def _como_caso_teste(c: CasoFirmware) -> CasoTeste:
    return CasoTeste(
        mecanismo="hmac",
        cenario=c.cenario,
        device_id=1,
        sequencia=c.sequencia,
        envelope=c.payload,
        resultado_esperado=c.resultado_esperado,
        motivo_esperado=c.detalhe_esperado,
    )


def executar(host: str, port: int, sequencia_inicial: int, timeout: float, csv_saida: Path) -> bool:
    respostas: "queue.Queue[dict]" = queue.Queue()

    def ao_conectar(client, userdata, flags, rc, props):
        if rc != 0:
            raise RuntimeError(f"falha ao conectar: {rc}")
        client.subscribe(TOPICO_STATUS)

    def ao_mensagem(client, userdata, msg):
        try:
            respostas.put(json.loads(msg.payload.decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            pass  # ex.: "conectado-com-tls" (não é JSON)

    cliente = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="matriz-hmac")
    cliente.tls_set(ca_certs=str(CA_FILE), tls_version=ssl.PROTOCOL_TLS_CLIENT)
    cliente.on_connect = ao_conectar
    cliente.on_message = ao_mensagem
    cliente.connect(host, port, keepalive=30)
    cliente.loop_start()

    coletor = ColetorResultados()
    rodada_id = uuid.uuid4().hex
    casos = montar_casos_hmac(sequencia_inicial)
    divergencias = 0
    try:
        for c in casos:
            caso = _como_caso_teste(c)
            while not respostas.empty():  # descarta sobras de rodadas anteriores
                respostas.get_nowait()
            coletor.registrar_envio(caso, rodada_id)
            cliente.publish(TOPICO_COMANDOS, c.payload, qos=0)
            try:
                r = respostas.get(timeout=timeout)
                seq_resposta = int(r.get("seq", -1))
                if seq_resposta != c.sequencia:
                    coletor.registrar_timeout(rodada_id, "hmac", c.cenario, 1, c.sequencia)
                    obs = ("sem_resposta", "sequencia_resposta_incorreta")
                    divergencias += 1
                    print(f"DIVERGE hmac/{c.cenario}: resposta seq={seq_resposta}, esperava {c.sequencia}")
                    continue
                coletor.registrar_confirmacao(
                    rodada_id, "hmac", c.cenario, 1, seq_resposta,
                    r.get("resultado", "?"), r.get("detalhe")
                )
                obs = (r.get("resultado"), r.get("detalhe"))
            except queue.Empty:
                coletor.registrar_timeout(rodada_id, "hmac", c.cenario, 1, c.sequencia)
                obs = ("sem_resposta", "timeout")
            esp = (c.resultado_esperado, c.detalhe_esperado)
            ok = obs == esp
            divergencias += 0 if ok else 1
            print(f"{'OK ' if ok else 'DIVERGE'} hmac/{c.cenario:22} esperado={esp} observado={obs}")
    finally:
        cliente.loop_stop()
        cliente.disconnect()

    coletor.salvar_csv(csv_saida)
    print(f"\nCSV: {csv_saida}  ({len(casos) - divergencias}/{len(casos)} conforme esperado)")
    return divergencias == 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Roda a matriz HMAC contra o ESP32 real.")
    ap.add_argument("--host", required=True, help="IP do broker (deve estar no SAN do certificado)")
    ap.add_argument("--port", type=int, default=8883)
    ap.add_argument("--sequencia-inicial", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--csv", type=Path, default=CSV_PADRAO)
    a = ap.parse_args()
    sys.exit(0 if executar(a.host, a.port, a.sequencia_inicial, a.timeout, a.csv) else 1)


if __name__ == "__main__":
    main()
