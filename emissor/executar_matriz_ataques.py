"""
executar_matriz_ataques.py — Envia a matriz de 4 cenários (Fase 6) a um
ESP32 real via MQTT/TLS, para o mecanismo pedido, e grava o CSV com o
resultado observado.

Generaliza `executar_matriz_hmac.py` (só HMAC) para os três mecanismos.
Roda UM mecanismo por chamada, porque a placa só pode estar com UM
`MECANISMO_AUTH` gravado por vez -- rode uma vez por mecanismo, reiniciando
a placa (e recomeçando a sequência) entre uma chamada e outra.

Pré-requisitos:
  - Mosquitto TLS no ar e ESP32 conectado, gravado com o firmware do
    MECANISMO_AUTH correspondente ao --mecanismo pedido aqui;
  - ESP32 RECÉM-REINICIADO (ele espera sequência > 0; use
    --sequencia-inicial se a placa já tiver aceitado comandos antes).

Uso:
    python3 executar_matriz_ataques.py hmac --host <IP>
    python3 executar_matriz_ataques.py ed25519 --host <IP>
    python3 executar_matriz_ataques.py mldsa44 --host <IP>

Nada aqui é simulado: o resultado observado é o JSON que o ESP32 publica em
`status/esp32-teste`. Sem resposta dentro do prazo, o caso vira timeout.
Sai com código 1 se algum observado divergir do esperado. Depois de rodar
os três mecanismos (3 chamadas, 3 CSVs), uma leitura manual dos três
arquivos confirma as 12 combinações da Fase 6.
"""

from __future__ import annotations

import argparse
import json
import queue
import ssl
import sys
import uuid
import time
from pathlib import Path

import paho.mqtt.client as mqtt
from sessao_experimental import Inscricoes, CAMPOS_TEMPOS, registrar_ambiente, argumentos_ambiente

from coletor import ColetorResultados
from matriz_ataques import CasoFirmware, montar_casos
from matriz_validacao import CasoTeste

ROOT = Path(__file__).resolve().parent.parent
CA_FILE = ROOT / "mosquitto" / "certs" / "ca.crt"
PASTA_CHAVES = Path(__file__).parent / "keys"
TOPICO_COMANDOS = "comandos/esp32-teste"
TOPICO_STATUS = "status/esp32-teste"


def _csv_padrao(nome_mecanismo: str) -> Path:
    return Path(__file__).parent / "dados" / f"matriz_resultados_{nome_mecanismo}_{time.time_ns()}_real.csv"


def _como_caso_teste(c: CasoFirmware) -> CasoTeste:
    return CasoTeste(
        mecanismo=c.mecanismo,
        cenario=c.cenario,
        device_id=1,
        sequencia=c.sequencia,
        envelope=c.payload,
        resultado_esperado=c.resultado_esperado,
        motivo_esperado=c.detalhe_esperado,
    )


def executar(
    nome_mecanismo: str, host: str, port: int, sequencia_inicial: int,
    timeout: float, csv_saida: Path,
) -> bool:
    respostas: "queue.Queue[dict]" = queue.Queue()

    def ao_mensagem(client, userdata, msg):
        try:
            respostas.put(json.loads(msg.payload.decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            pass  # ex.: "conectado-com-tls" (não é JSON)

    cliente = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"matriz-{nome_mecanismo}")
    cliente.tls_set(ca_certs=str(CA_FILE), tls_version=ssl.PROTOCOL_TLS_CLIENT)
    inscricoes = Inscricoes(cliente, [TOPICO_STATUS])
    cliente.on_message = ao_mensagem
    cliente.connect(host, port, keepalive=30)
    cliente.loop_start()

    coletor = ColetorResultados()
    rodada_id = uuid.uuid4().hex
    divergencias = 0
    try:
        inscricoes.aguardar()
        casos = montar_casos(nome_mecanismo, sequencia_inicial, PASTA_CHAVES)
        for c in casos:
            caso = _como_caso_teste(c)
            while not respostas.empty():  # descarta sobras de rodadas anteriores
                respostas.get_nowait()
            coletor.registrar_envio(caso, rodada_id)
            inscricoes.publicar(cliente, TOPICO_COMANDOS, c.payload)
            try:
                r = respostas.get(timeout=timeout)
                seq_resposta = int(r.get("seq", -1))
                if seq_resposta != c.sequencia:
                    coletor.registrar_timeout(rodada_id, nome_mecanismo, c.cenario, 1, c.sequencia)
                    obs = ("sem_resposta", "sequencia_resposta_incorreta")
                    divergencias += 1
                    print(f"DIVERGE {nome_mecanismo}/{c.cenario}: resposta seq={seq_resposta}, esperava {c.sequencia}")
                    continue
                coletor.registrar_confirmacao(
                    rodada_id, nome_mecanismo, c.cenario, 1, seq_resposta,
                    r.get("resultado", "?"), r.get("detalhe")
                )
                obs = (r.get("resultado"), r.get("detalhe"))
            except queue.Empty:
                coletor.registrar_timeout(rodada_id, nome_mecanismo, c.cenario, 1, c.sequencia)
                obs = ("sem_resposta", "timeout")
            esp = (c.resultado_esperado, c.detalhe_esperado)
            ok = obs == esp
            divergencias += 0 if ok else 1
            print(f"{'OK ' if ok else 'DIVERGE'} {nome_mecanismo}/{c.cenario:22} esperado={esp} observado={obs}")
        if inscricoes.desconectado:
            raise RuntimeError("Conexão interrompida durante a coleta")
    finally:
        cliente.loop_stop()
        cliente.disconnect()

    coletor.salvar_csv(csv_saida)
    print(f"\nCSV: {csv_saida}  ({len(casos) - divergencias}/{len(casos)} conforme esperado)")
    return divergencias == 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Roda a matriz de ataques (Fase 6) contra o ESP32 real, um mecanismo por vez.")
    ap.add_argument("mecanismo", choices=("hmac", "ed25519", "mldsa44", "falcon512", "xmss"))
    ap.add_argument("--host", required=True, help="IP do broker (deve estar no SAN do certificado)")
    ap.add_argument("--port", type=int, default=8883)
    ap.add_argument("--sequencia-inicial", type=int, default=1,
                     help="Próxima sequência que a placa espera (1 logo após boot/reset).")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--csv", type=Path, default=None)
    argumentos_ambiente(ap)
    a = ap.parse_args()
    csv_saida = a.csv or _csv_padrao(a.mecanismo)
    if not CA_FILE.is_file():
        ap.error(f"Certificado CA não encontrado: {CA_FILE}")
    from executar_rodada_metricas import _indice_xmss
    inicio = _indice_xmss() if a.mecanismo == "xmss" else None
    try:
        ok = executar(a.mecanismo, a.host, a.port, a.sequencia_inicial, a.timeout, csv_saida)
    finally:
        registrar_ambiente(csv_saida, a, inicio, _indice_xmss() if a.mecanismo == "xmss" else None)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
