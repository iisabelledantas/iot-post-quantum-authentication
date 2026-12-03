"""
capturar_serial.py — captura a saída serial do ESP32 a partir de um reset limpo.

Por que existe: `arduino-cli monitor` não captura nada quando o stdin não é
um terminal (como dentro de um script), e abrir a porta com DTR/RTS ativos
segura o ESP32 em reset (EN em nível baixo) em placas DevKit. Aqui as duas
linhas são controladas explicitamente: pulso em RTS para resetar e, depois,
RTS/DTR liberados para o firmware rodar.

Uso: python3 capturar_serial.py [porta] [segundos]   (padrão /dev/ttyUSB0 30)
Escreve a saída em stdout.
"""

from __future__ import annotations

import sys
import time

import serial  # pyserial


def main() -> None:
    porta = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyUSB0"
    segundos = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0

    s = serial.Serial()
    s.port = porta
    s.baudrate = 115200
    s.timeout = 0.2
    s.dtr = False  # definir ANTES de abrir evita o pulso de reset ao abrir
    s.rts = False
    s.open()

    # Reset limpo: EN baixo (RTS=1) com IO0 alto (DTR=0) -> boot normal.
    s.rts = True
    time.sleep(0.1)
    s.rts = False
    s.reset_input_buffer()

    fim = time.monotonic() + segundos
    while time.monotonic() < fim:
        dados = s.read(512)
        if dados:
            sys.stdout.write(dados.decode("utf-8", errors="replace").replace("\r", ""))
            sys.stdout.flush()
    s.close()


if __name__ == "__main__":
    main()
