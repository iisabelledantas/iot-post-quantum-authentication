"""
teste_fim_a_fim.py — Roda o dispositivo simulado e o emissor no mesmo
processo, publica alguns comandos e confere as confirmações.

Este é o teste automatizado por trás do critério de conclusão "Testar
publicação e confirmação com cliente simulado". Rode-o depois de subir o
Mosquitto local (Fase 1):

    mosquitto -c mosquitto/mosquitto_fase1.conf -v &
    python3 teste_fim_a_fim.py

Saída esperada: todas as rodadas "OK", processo termina com código 0.
"""

from __future__ import annotations

import sys
import threading
import time

from dispositivo_simulado import DispositivoSimulado
from mqtt_emissor import EmissorMQTT
from protocolo import Comando, OPERACAO_DESLIGAR, OPERACAO_LIGAR

HOST = "127.0.0.1"
PORT = 1883
DEVICE_ID = 1


def main() -> int:
    dispositivo = DispositivoSimulado(HOST, PORT, DEVICE_ID)
    thread_dispositivo = threading.Thread(target=dispositivo.rodar_para_sempre, daemon=True)
    thread_dispositivo.start()
    time.sleep(0.5)  # da tempo do dispositivo simulado conectar e se inscrever

    emissor = EmissorMQTT(HOST, PORT, DEVICE_ID, timeout_s=3.0)
    emissor.conectar()

    casos = [
        Comando(device_id=DEVICE_ID, operacao=OPERACAO_LIGAR, sequencia=1),
        Comando(device_id=DEVICE_ID, operacao=OPERACAO_DESLIGAR, sequencia=2),
        Comando(device_id=DEVICE_ID, operacao=OPERACAO_LIGAR, sequencia=3),
    ]

    falhas = 0
    latencias_ms = []
    for comando in casos:
        confirmacao, latencia_s = emissor.publicar_e_aguardar(comando)
        if confirmacao is None or confirmacao.sequencia != comando.sequencia:
            print(f"[teste] FALHA para {comando}")
            falhas += 1
        else:
            latencias_ms.append(latencia_s * 1000)
            print(f"[teste] OK para {comando} ({latencia_s * 1000:.1f} ms)")

    emissor.desconectar()

    print()
    if falhas:
        print(f"[teste] RESULTADO: {falhas}/{len(casos)} rodada(s) falharam")
        return 1

    media = sum(latencias_ms) / len(latencias_ms)
    print(f"[teste] RESULTADO: {len(casos)}/{len(casos)} rodadas OK, latencia media {media:.1f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
