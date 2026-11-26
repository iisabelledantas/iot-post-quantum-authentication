import argparse
import json
import os
import socket
import ssl
import struct
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
CA_FILE = ROOT / "mosquitto" / "certs" / "ca.crt"
COMMAND_TOPIC = b"comandos/esp32-teste"
STATUS_TOPIC = b"status/esp32-teste"


def hmac_do_comando(acao, sequencia):
    # Mesmo formato canônico >IBI usado por emissor/protocolo.py.
    operacao = 1 if acao == "ligar" else 0
    canonico = struct.pack(">IBI", 1, operacao, sequencia)
    from autenticacao import assinar_hmac

    return assinar_hmac(canonico).hex()


def encode_remaining_length(length):
    encoded = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length:
            digit |= 0x80
        encoded.append(digit)
        if not length:
            return bytes(encoded)


def encode_string(value):
    encoded = value.encode("utf-8")
    return len(encoded).to_bytes(2, "big") + encoded


def read_exact(connection, length):
    result = bytearray()
    while len(result) < length:
        chunk = connection.recv(length - len(result))
        if not chunk:
            raise ConnectionError("Broker fechou a conexão inesperadamente.")
        result.extend(chunk)
    return bytes(result)


def read_packet(connection):
    header = read_exact(connection, 1)[0]
    remaining = 0
    multiplier = 1
    for _ in range(4):
        digit = read_exact(connection, 1)[0]
        remaining += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            return header, read_exact(connection, remaining)
        multiplier *= 128
    raise ValueError("Pacote MQTT inválido: tamanho excede quatro bytes.")


def send_packet(connection, header, body):
    connection.sendall(bytes([header]) + encode_remaining_length(len(body)) + body)


def connect_mqtt(host, port):
    context = ssl.create_default_context(cafile=str(CA_FILE))
    raw_socket = socket.create_connection((host, port), timeout=8)
    connection = context.wrap_socket(raw_socket, server_hostname=host)
    connection.settimeout(12)

    client_id = f"pc-test-{os.urandom(4).hex()}"
    body = (
        b"\x00\x04MQTT\x04\x02\x00\x3c"
        + encode_string(client_id)
    )
    send_packet(connection, 0x10, body)
    header, response = read_packet(connection)
    if header >> 4 != 2 or response != b"\x00\x00":
        connection.close()
        raise ConnectionError(f"Broker recusou MQTT CONNECT: {response.hex()}")
    return connection


def run_test(host, port, action, sequence):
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

        if action == "malformado":
            payload = f'{{"acao":"x","seq":{sequence}}}'.encode("ascii")
            expected_result = "rejeitado"
        elif action in ("limite-128", "exceder-128"):
            payload = json.dumps(
                {"acao": "ligar", "seq": sequence, "mac": hmac_do_comando("ligar", sequence)},
                separators=(",", ":"),
            ).encode("ascii")
            target_size = 128 if action == "limite-128" else 129
            if len(payload) > target_size:
                raise ValueError(
                    f"A sequência deixa o JSON maior que {target_size} bytes."
                )
            payload += b" " * (target_size - len(payload))
            expected_result = "aceito" if action == "limite-128" else "rejeitado"
        else:
            if action == "mac-invalido":
                acao = "ligar"
                mac_bytes = bytearray.fromhex(hmac_do_comando(acao, sequence))
                mac_bytes[0] ^= 0x01
                mac = mac_bytes.hex()
                expected_result = "rejeitado"
            else:
                acao = action
                mac = hmac_do_comando(acao, sequence)
                expected_result = "aceito"
            payload = json.dumps(
                {"acao": acao, "seq": sequence, "mac": mac},
                separators=(",", ":"),
            ).encode("ascii")

        publish_body = encode_string(COMMAND_TOPIC.decode("ascii")) + payload
        send_packet(connection, 0x30, publish_body)
        print(f"Publicado em comandos/esp32-teste ({len(payload)} bytes).")
        if action not in ("limite-128", "exceder-128"):
            print(f"Payload: {payload.decode('ascii')}")
        print("Aguardando resposta em status/esp32-teste...")

        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            header, response = read_packet(connection)
            if header >> 4 != 3:
                continue

            topic_length = int.from_bytes(response[:2], "big")
            topic = response[2 : 2 + topic_length]
            response_payload = response[2 + topic_length :]
            if topic != STATUS_TOPIC:
                continue

            result = json.loads(response_payload.decode("utf-8"))
            print(f"Resposta do ESP32: {json.dumps(result, ensure_ascii=False)}")
            if result.get("resultado") != expected_result:
                raise RuntimeError(
                    f"Esperava resultado {expected_result!r}, "
                    f"mas recebi {result.get('resultado')!r}."
                )
            if action not in ("malformado", "exceder-128") and (
                result.get("seq") != sequence
            ):
                raise RuntimeError("A sequência confirmada não corresponde.")
            if action == "exceder-128" and result.get("seq") != 0:
                raise RuntimeError("O payload acima do limite não foi rejeitado no parse.")
            print("TESTE PASSOU")
            return

        raise TimeoutError("O ESP32 não respondeu em 12 segundos.")
    finally:
        try:
            connection.sendall(b"\xE0\x00")
        except OSError:
            pass
        connection.close()


def main():
    parser = argparse.ArgumentParser(
        description="Envia comando MQTT/TLS ao ESP32 e verifica o status."
    )
    parser.add_argument(
        "acao",
        choices=(
            "ligar",
            "desligar",
            "malformado",
            "mac-invalido",
            "limite-128",
            "exceder-128",
        ),
        help="Comando ou teste de tamanho para enviar.",
    )
    parser.add_argument(
        "sequencia",
        type=int,
        help="Número de sequência; use 1, 2, 3... para comandos válidos.",
    )
    parser.add_argument("--host", default="172.20.10.5", help="IP do broker.")
    parser.add_argument("--port", type=int, default=8883, help="Porta TLS.")
    args = parser.parse_args()

    if args.sequencia < 1:
        parser.error("A sequência deve ser maior que zero.")
    if not CA_FILE.is_file():
        parser.error(f"Certificado CA não encontrado: {CA_FILE}")

    try:
        run_test(args.host, args.port, args.acao, args.sequencia)
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        parser.exit(1, f"Falha no teste: {error}\n")


if __name__ == "__main__":
    main()
