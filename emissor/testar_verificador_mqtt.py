"""
testar_verificador_mqtt.py — Envia UM comando legítimo ao ESP32 real, pelo
MQTT/TLS, assinado com qualquer um dos três mecanismos, e confere que o
verificador do firmware aceita e executa.

Esta é a generalização de `cliente_mqtt_tls_hmac.py` (que já fazia isso,
mas só para HMAC) para os três mecanismos -- é exatamente o critério de
validação da Fase 5 do roteiro: "um comando legítimo, assinado com
qualquer um dos três mecanismos, é aceito e executado corretamente, com
confirmação recebida pelo emissor", repetido uma vez por mecanismo (cada
teste pressupõe que a placa foi gravada com o firmware daquele mecanismo
-- `MECANISMO_AUTH` em firmware/esp32_autenticador_mqtt/limites_mensagem.h).

Reaproveita a implementação MQTT/TLS "crua" (sem biblioteca MQTT) já
escrita e validada em `cliente_mqtt_tls_hmac.py`, só trocando como o payload é
assinado.

Uso:
    python3 testar_verificador_mqtt.py hmac ligar 1 --host <IP>
    python3 testar_verificador_mqtt.py ed25519 ligar 1 --host <IP>
    python3 testar_verificador_mqtt.py mldsa44 ligar 1 --host <IP>

Pré-requisito: a placa precisa estar rodando a build correspondente ao
mecanismo pedido (ver firmware/esp32_autenticador_mqtt/NOTAS.md).
"""

from __future__ import annotations

import argparse
import json
import struct
import time
from pathlib import Path

from mecanismos import MECANISMOS, carregar_chave_privada
from cliente_mqtt_tls_hmac import (
    CA_FILE,
    COMMAND_TOPIC,
    STATUS_TOPIC,
    connect_mqtt,
    encode_string,
    read_packet,
    send_packet,
)

PASTA_CHAVES = Path(__file__).parent / "keys"
DEVICE_ID_FIRMWARE = 1  # mesmo valor fixo usado por esp32_autenticador_mqtt.ino


def payload_canonico(acao: str, sequencia: int) -> bytes:
    """>IBI: device_id, operacao, sequencia -- idêntico nos três mecanismos."""
    operacao = 1 if acao == "ligar" else 0
    return struct.pack(">IBI", DEVICE_ID_FIRMWARE, operacao, sequencia)


def montar_payload_mqtt(nome_mecanismo: str, acao: str, sequencia: int) -> bytes:
    if acao not in ("ligar", "desligar"):
        raise ValueError(f"acao invalida: {acao!r}")
    mecanismo = MECANISMOS[nome_mecanismo]
    chave_privada = carregar_chave_privada(PASTA_CHAVES, mecanismo)
    payload_canon = payload_canonico(acao, sequencia)
    assinatura = mecanismo.assinar(chave_privada, payload_canon)
    if len(assinatura) != mecanismo.tamanho_assinatura:
        raise RuntimeError(
            f"{nome_mecanismo}: assinatura com {len(assinatura)} bytes, "
            f"esperado {mecanismo.tamanho_assinatura}"
        )
    comando = {"acao": acao, "seq": sequencia, "mac": assinatura.hex()}
    return json.dumps(comando, separators=(",", ":")).encode("ascii")


def run(nome_mecanismo: str, acao: str, sequencia: int, host: str, port: int) -> None:
    payload = montar_payload_mqtt(nome_mecanismo, acao, sequencia)
    print(f"Mecanismo: {nome_mecanismo}  |  payload JSON: {len(payload)} bytes")

    connection = connect_mqtt(host, port)
    try:
        packet_id = 1
        subscribe_body = (
            packet_id.to_bytes(2, "big")
            + encode_string(STATUS_TOPIC.decode("ascii"))
            + b"\x00"
        )
        send_packet(connection, 0x82, subscribe_body)
        header, response = read_packet(connection)
        if (
            header >> 4 != 9
            or response[:2] != packet_id.to_bytes(2, "big")
            or response[2:] != b"\x00"
        ):
            raise ConnectionError("Não foi possível assinar o tópico de status.")

        publish_body = encode_string(COMMAND_TOPIC.decode("ascii")) + payload
        send_packet(connection, 0x30, publish_body)
        print(f"Publicado em {COMMAND_TOPIC.decode()} ({len(payload)} bytes).")
        print(f"Payload: {payload.decode('ascii')}")
        print(f"Aguardando resposta em {STATUS_TOPIC.decode()}...")

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            header, response = read_packet(connection)
            if header >> 4 != 3:
                continue
            topic_length = int.from_bytes(response[:2], "big")
            topic = response[2 : 2 + topic_length]
            response_payload = response[2 + topic_length :]
            if topic != STATUS_TOPIC:
                continue

            resultado = json.loads(response_payload.decode("utf-8"))
            print(f"Resposta do ESP32: {json.dumps(resultado, ensure_ascii=False)}")
            if resultado.get("resultado") != "aceito":
                raise RuntimeError(
                    f"Esperava 'aceito' (mecanismo={nome_mecanismo}), "
                    f"recebi {resultado.get('resultado')!r} "
                    f"(detalhe={resultado.get('detalhe')!r})"
                )
            if resultado.get("seq") != sequencia:
                raise RuntimeError("A sequência confirmada não corresponde.")
            print(f"TESTE PASSOU ({nome_mecanismo}, seq={sequencia}).")
            return

        raise TimeoutError("O ESP32 não respondeu em 15 segundos.")
    finally:
        try:
            connection.sendall(b"\xE0\x00")
        except OSError:
            pass
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Envia UM comando legítimo ao ESP32 via MQTT/TLS, assinado com o "
            "mecanismo escolhido, e confere a confirmação (critério da Fase 5)."
        )
    )
    parser.add_argument("mecanismo", choices=sorted(MECANISMOS), help="Mecanismo de autenticação.")
    parser.add_argument("acao", choices=("ligar", "desligar"), help="Comando a enviar.")
    parser.add_argument("sequencia", type=int, help="Número de sequência (crescente, >=1).")
    parser.add_argument("--host", required=True, help="IP do broker.")
    parser.add_argument("--port", type=int, default=8883, help="Porta TLS.")
    args = parser.parse_args()

    if args.sequencia < 1:
        parser.error("A sequência deve ser maior que zero.")
    if not CA_FILE.is_file():
        parser.error(f"Certificado CA não encontrado: {CA_FILE}")

    try:
        run(args.mecanismo, args.acao, args.sequencia, args.host, args.port)
    except (OSError, ValueError, RuntimeError, TimeoutError, FileNotFoundError) as error:
        parser.exit(1, f"Falha no teste: {error}\n")


if __name__ == "__main__":
    main()
