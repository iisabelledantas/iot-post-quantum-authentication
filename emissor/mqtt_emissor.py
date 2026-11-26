"""
mqtt_emissor.py — Publica um comando no broker e aguarda a confirmação.

Implementa o lado do emissor da Fase 2 do roteiro: publica em
`comandos/<device_id>`, assina no tópico `status/<device_id>` e mede o
tempo decorrido entre o publish e a confirmação (ou o timeout).

Esta versão ainda NÃO assina/autentica o comando (isso é só o "formato dos
comandos" — a autenticação entra no próximo bloco, com HMAC/Ed25519/
ML-DSA-44 anexados ao payload). O ESP32 real também ainda não existe nesta
tarefa, então use `dispositivo_simulado.py` (nesta mesma pasta) para testar
o fluxo completo de publish + confirmação sem hardware.

Uso:
    python3 mqtt_emissor.py --device-id 1 --operacao ligar --sequencia 1
    python3 mqtt_emissor.py --device-id 1 --operacao desligar --sequencia 2 --host 127.0.0.1

Pré-requisito: broker MQTT rodando localmente (ver mosquitto/mosquitto_fase1.conf
do repositório da Fase 1) e a lib `paho-mqtt` instalada (`pip install paho-mqtt`).
"""

from __future__ import annotations

import argparse
import threading
import time

import paho.mqtt.client as mqtt

from protocolo import (
    Comando,
    Confirmacao,
    NOMES_OPERACAO,
    OPERACAO_DESLIGAR,
    OPERACAO_LIGAR,
    topico_comandos,
    topico_status,
)

NOME_PARA_OPERACAO = {"ligar": OPERACAO_LIGAR, "desligar": OPERACAO_DESLIGAR}


class EmissorMQTT:
    """Publica um comando e aguarda (com timeout) a confirmação correspondente."""

    def __init__(self, host: str, port: int, device_id: int, timeout_s: float = 5.0):
        self.host = host
        self.port = port
        self.device_id = device_id
        self.timeout_s = timeout_s

        self._evento_confirmacao = threading.Event()
        self._confirmacao_recebida: Confirmacao | None = None
        self._sequencia_esperada: int | None = None

        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"emissor-{device_id}")
        self.client.on_connect = self._ao_conectar
        self.client.on_message = self._ao_receber_mensagem

    def _ao_conectar(self, client, userdata, flags, reason_code, properties):
        if reason_code != 0:
            raise RuntimeError(f"falha ao conectar ao broker: {reason_code}")
        topico = topico_status(self.device_id)
        client.subscribe(topico, qos=0)
        print(f"[emissor] conectado e inscrito em {topico}")

    def _ao_receber_mensagem(self, client, userdata, msg):
        try:
            confirmacao = Confirmacao.desempacotar_json(msg.payload)
        except Exception as exc:  # noqa: BLE001 - só queremos logar e ignorar lixo
            print(f"[emissor] mensagem de status ilegível, ignorando: {exc}")
            return

        if confirmacao.device_id != self.device_id:
            return
        if self._sequencia_esperada is not None and confirmacao.sequencia != self._sequencia_esperada:
            print(
                f"[emissor] confirmacao para sequencia {confirmacao.sequencia}, "
                f"mas esperava {self._sequencia_esperada} — ignorando"
            )
            return

        self._confirmacao_recebida = confirmacao
        self._evento_confirmacao.set()

    def conectar(self) -> None:
        self.client.connect(self.host, self.port, keepalive=30)
        self.client.loop_start()
        # pequena espera para garantir que a inscrição em status/<id> já
        # aconteceu antes de publicarmos o primeiro comando
        time.sleep(0.3)

    def desconectar(self) -> None:
        self.client.loop_stop()
        self.client.disconnect()

    def publicar_e_aguardar(
        self, comando: Comando, payload_bytes: bytes | None = None
    ) -> tuple[Confirmacao | None, float]:
        """Publica o comando e aguarda a confirmação. Retorna (confirmacao_ou_None, latencia_s).

        `payload_bytes`, quando informado, é o que de fato vai no MQTT (por
        exemplo, o envelope payload+assinatura montado pelo
        `emissor_autenticado.py`). O default (`None`) continua publicando
        só os 9 bytes do comando, sem autenticação — o comportamento desta
        tarefa anterior (bloco 2).
        """
        self._evento_confirmacao.clear()
        self._confirmacao_recebida = None
        self._sequencia_esperada = comando.sequencia

        topico = topico_comandos(comando.device_id)
        payload = payload_bytes if payload_bytes is not None else comando.empacotar()

        t0 = time.perf_counter()
        info = self.client.publish(topico, payload, qos=0)
        info.wait_for_publish(timeout=2.0)
        print(f"[emissor] publicado em {topico}: {payload.hex()} ({len(payload)} bytes) — {comando}")

        recebeu = self._evento_confirmacao.wait(timeout=self.timeout_s)
        t1 = time.perf_counter()
        latencia_s = t1 - t0

        if not recebeu:
            print(f"[emissor] TIMEOUT após {self.timeout_s}s — nenhuma confirmacao recebida")
            return None, latencia_s

        print(
            f"[emissor] confirmacao recebida em {latencia_s * 1000:.1f} ms: "
            f"{self._confirmacao_recebida}"
        )
        return self._confirmacao_recebida, latencia_s


def main() -> None:
    ap = argparse.ArgumentParser(description="Publica um comando de teste e aguarda a confirmacao.")
    ap.add_argument("--host", default="127.0.0.1", help="endereco do broker Mosquitto local")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--device-id", type=int, required=True)
    ap.add_argument("--operacao", choices=sorted(NOME_PARA_OPERACAO), required=True)
    ap.add_argument("--sequencia", type=int, required=True)
    ap.add_argument("--timeout", type=float, default=5.0, help="segundos de espera pela confirmacao")
    args = ap.parse_args()

    comando = Comando(
        device_id=args.device_id,
        operacao=NOME_PARA_OPERACAO[args.operacao],
        sequencia=args.sequencia,
    )

    emissor = EmissorMQTT(args.host, args.port, args.device_id, timeout_s=args.timeout)
    emissor.conectar()
    try:
        confirmacao, latencia_s = emissor.publicar_e_aguardar(comando)
        if confirmacao is None:
            raise SystemExit(1)
    finally:
        emissor.desconectar()


if __name__ == "__main__":
    main()
