"""Executa uma rodada do emissor com a placa recém-reiniciada e registra o serial.

Reinicia o ESP32 (pulso em RTS), espera a conexão MQTT/TLS, confere no serial
o modo Wi-Fi esperado (linha ``[experimento] wifi_ps=...``) e só então executa
o comando do emissor, com ``emissor/`` como diretório de trabalho. O serial
inteiro da rodada é gravado em ``<log_serial>``.

Uso:
    python3 ferramentas/rodada_com_serial.py <porta> <wifi_ps_esperado> <log_serial> -- <comando...>

Sai com 3 se a placa não conectar em 90 s ou se o modo Wi-Fi não for o esperado
(o comando não é executado); caso contrário, com o código de saída do comando.
Um ``<log_serial>`` relativo é resolvido a partir do diretório atual.
Requer ``pyserial``.
"""
import subprocess
import sys
import threading
import time
from pathlib import Path

import serial

porta, ps_esperado, log = sys.argv[1], sys.argv[2], Path(sys.argv[3])
cmd = sys.argv[sys.argv.index("--") + 1:]
EMISSOR = Path(__file__).resolve().parent.parent / "emissor"

# DTR/RTS desativados ao abrir: em placas DevKit, ativos seguram o ESP32 em reset.
s = serial.Serial(); s.port = porta; s.baudrate = 115200; s.timeout = 0.2
s.dtr = False; s.rts = False; s.open()
s.rts = True; time.sleep(0.1); s.rts = False; s.reset_input_buffer()
buf = []
parar = threading.Event()


def leitor():
    while not parar.is_set():
        d = s.read(512)
        if d:
            buf.append(d.decode("utf-8", errors="replace").replace("\r", ""))


t = threading.Thread(target=leitor, daemon=True); t.start()

fim = time.monotonic() + 90
while time.monotonic() < fim and "TLS... conectado." not in "".join(buf):
    time.sleep(0.3)
time.sleep(1.5)
texto = "".join(buf)
exp = [l[l.index("[experimento]"):] for l in texto.splitlines() if "[experimento]" in l]
print("serial:", " | ".join(exp), flush=True)
ok = "TLS... conectado." in texto and f"wifi_ps={ps_esperado}" in texto
rc = 3
if not ok:
    print(f"ABORTADO: conexão ou wifi_ps={ps_esperado} não confirmados no serial; comando NÃO executado", flush=True)
else:
    print(f"comando iniciado em {time.strftime('%Y-%m-%dT%H:%M:%S%z')}", flush=True)
    rc = subprocess.run(cmd, cwd=EMISSOR).returncode
    print(f"comando terminou em {time.strftime('%Y-%m-%dT%H:%M:%S%z')}, rc={rc}", flush=True)
    time.sleep(2)
parar.set(); t.join(1); s.close()
log.parent.mkdir(parents=True, exist_ok=True)
log.write_text("".join(buf))
texto = "".join(buf)
falhas = [l for l in texto.splitlines() if ("falhou" in l or "desconectado" in l or "falha" in l)]
print(f"serial: {len(texto.splitlines())} linhas -> {log}; eventos de métrica: {texto.count('[metricas] {')}; linhas de falha/desconexão: {len(falhas)}", flush=True)
for l in falhas[:5]:
    print("   ", l, flush=True)
sys.exit(rc)
