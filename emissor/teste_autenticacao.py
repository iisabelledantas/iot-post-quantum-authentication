"""
teste_autenticacao.py — Valida localmente que os três mecanismos recebem
exatamente os mesmos 9 bytes, e testa o publish+confirmação autenticado
de ponta a ponta (sem hardware), um mecanismo de cada vez.

Critério de conclusão da tarefa: "Validar localmente que os três recebem
os mesmos bytes." Isso é o maior risco apontado no roteiro de
implementação (Fase 5): "é fácil, sem perceber, deixar um mecanismo
autenticar um campo a mais ou a menos que os outros."

Duas verificações:
  1. SEM MQTT — monta o envelope dos três mecanismos para o MESMO comando
     e confere que os primeiros 9 bytes (o que de fato é assinado) são
     byte-a-byte IDÊNTICOS nos três, e que o tamanho de cada assinatura
     bate com o esperado (32/64/2420).
  2. COM MQTT (requer Mosquitto local rodando) — publica um comando
     autenticado por cada um dos três mecanismos contra o
     `dispositivo_simulado.py` e confere que a confirmação chega
     corretamente, independente do mecanismo escolhido.

Uso:
    mosquitto -c mosquitto/mosquitto_fase1.conf -v &
    python3 teste_autenticacao.py
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

from dispositivo_simulado import DispositivoSimulado
from emissor_autenticado import montar_envelope_autenticado
from mecanismos import MECANISMOS
from mqtt_emissor import EmissorMQTT
from protocolo import Comando, OPERACAO_LIGAR

HOST = "127.0.0.1"
PORT = 1883
DEVICE_ID = 1
PASTA_CHAVES = Path(__file__).parent / "keys"


def verificar_mesmos_bytes() -> bool:
    print("=== 1) Verificação local: os três mecanismos autenticam os mesmos 9 bytes? ===")
    comando = Comando(device_id=DEVICE_ID, operacao=OPERACAO_LIGAR, sequencia=7)

    payloads_vistos = set()
    ok = True
    for nome_mecanismo in sorted(MECANISMOS):
        envelope = montar_envelope_autenticado(comando, nome_mecanismo, PASTA_CHAVES)
        payload = envelope[:9]
        assinatura = envelope[9:]
        mecanismo = MECANISMOS[nome_mecanismo]

        payloads_vistos.add(payload)

        tamanho_ok = len(assinatura) == mecanismo.tamanho_assinatura
        if not tamanho_ok:
            ok = False
        print(
            f"  {nome_mecanismo:<8} payload={payload.hex()} "
            f"assinatura={len(assinatura)} bytes "
            f"(esperado {mecanismo.tamanho_assinatura}) "
            f"{'OK' if tamanho_ok else 'FALHOU'}"
        )

    if len(payloads_vistos) != 1:
        print("  FALHA: os payloads divergem entre mecanismos! Isso invalidaria a comparacao do artigo.")
        return False

    print(f"  OK: todos os mecanismos assinaram o mesmo payload de 9 bytes ({next(iter(payloads_vistos)).hex()})")
    return ok


def verificar_publish_confirma_por_mecanismo() -> bool:
    print("\n=== 2) Publish + confirmação autenticados, um mecanismo por vez (sem hardware) ===")

    dispositivo = DispositivoSimulado(HOST, PORT, DEVICE_ID)
    thread_dispositivo = threading.Thread(target=dispositivo.rodar_para_sempre, daemon=True)
    thread_dispositivo.start()
    time.sleep(0.5)

    emissor = EmissorMQTT(HOST, PORT, DEVICE_ID, timeout_s=3.0)
    emissor.conectar()

    falhas = 0
    try:
        for i, nome_mecanismo in enumerate(sorted(MECANISMOS), start=1):
            comando = Comando(device_id=DEVICE_ID, operacao=OPERACAO_LIGAR, sequencia=100 + i)
            envelope = montar_envelope_autenticado(comando, nome_mecanismo, PASTA_CHAVES)

            confirmacao, latencia_s = emissor.publicar_e_aguardar(comando, payload_bytes=envelope)
            if confirmacao is None or confirmacao.sequencia != comando.sequencia:
                print(f"  {nome_mecanismo:<8} FALHOU (sem confirmacao ou sequencia incorreta)")
                falhas += 1
            else:
                print(
                    f"  {nome_mecanismo:<8} OK — envelope {len(envelope)} bytes, "
                    f"confirmacao em {latencia_s * 1000:.1f} ms"
                )
    finally:
        emissor.desconectar()

    return falhas == 0


def main() -> int:
    passo1_ok = verificar_mesmos_bytes()
    passo2_ok = verificar_publish_confirma_por_mecanismo()

    print()
    if passo1_ok and passo2_ok:
        print("[teste] RESULTADO: tudo OK — mesmos bytes autenticados nos três mecanismos, publish+confirmação funcionando para os três.")
        return 0
    print("[teste] RESULTADO: alguma verificacao falhou, veja acima.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
