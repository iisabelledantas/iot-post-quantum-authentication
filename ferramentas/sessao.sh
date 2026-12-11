# Configuração compartilhada pelas ferramentas de coleta (carregada com `source`).
# Os valores padrão são os da sessão recoleta_20261210, usada no artigo. Para uma
# nova sessão, sobrescreva-os por variáveis de ambiente (ex.: HOST=... SESSAO=...).

R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # raiz do repositório
PY="${PY:-$R/emissor/.venv/bin/python}"
CLI="${ARDUINO_CLI:-arduino-cli}"
PORTA="${PORTA:-/dev/ttyUSB0}"
FQBN=esp32:esp32:esp32
BUILDS="${BUILDS:-$R/build}"                           # build-<mecanismo>-<ps>/ (ignorado pelo git)

HOST="${HOST:-172.20.10.2}"
SESSAO="${SESSAO:-recoleta_20261210}"
REDE="${REDE:-hotspot-iphone-172.20.10.0_28}"
CORE="${CORE:-3.3.11}"
LIBS="${LIBS:-PubSubClient=2.8;mldsa=0.3.0;refs=Falcon-impl-20211101,xmss-reference-171ccbd}"
COMMIT="${COMMIT:-$(git -C "$R" rev-parse HEAD)}"
SHA="${SHA:-1}"                                        # valor exibido no serial (sha_hw_config)
OBS_BASE="${OBS_BASE:-hotspot iPhone, PC/broker 172.20.10.2; broker pqc-mosquitto-tls (eclipse-mosquitto 2.1.4), TLS 1.2, porta 8883; mesma placa e alimentação USB; placa recém-reiniciada}"
BASE="dados/${SESSAO}"                                 # relativo a emissor/

declare -A NUM=([hmac]=1 [ed25519]=2 [mldsa44]=3 [falcon512]=4 [xmss]=5)
# Identificadores NÃO secretos das chaves autorizadas da sessão recoleta_20261210.
declare -A CHAVE=([hmac]=hmac-20261210 [ed25519]=ed25519-5f47586b4dfc1356 [mldsa44]=mldsa44-9ed9c9374df3bd82 [falcon512]=falcon512-473c088479ce7abb [xmss]=xmss-11a74613901dda46)

RUN="$PY $R/ferramentas/rodada_com_serial.py $PORTA"

saldo_xmss() {
  "$PY" -c 'import estado_xmss as e; from pathlib import Path; s=e.status(Path("keys/xmss_privada.bin")); print(f"XMSS {s.impressao_digital}: proximo_indice={s.proximo_indice} restantes={s.restantes}")'
}

gravar() { # <mecanismo> <ps>
  "$CLI" upload -p "$PORTA" --fqbn "$FQBN" --input-dir "$BUILDS/build-$1-$2" "$R/firmware/esp32_autenticador_mqtt" >/dev/null 2>&1 \
    || { echo "upload falhou (build-$1-$2)"; exit 1; }
}

bin_sha() { sha256sum "$BUILDS/build-$1-$2/esp32_autenticador_mqtt.ino.bin" | cut -c1-16; }
