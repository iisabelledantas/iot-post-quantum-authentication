#!/usr/bin/env bash
# Compila o firmware para cada mecanismo pedido, com o modo Wi-Fi indicado.
# Uso: ferramentas/compilar_firmware.sh <ps> <mecanismo> [<mecanismo> ...]
#   <ps>: 0 = WIFI_PS_NONE (coleta principal), 1 = WIFI_PS_MIN_MODEM (diagnóstico)
#   <mecanismo>: hmac ed25519 mldsa44 falcon512 xmss
# Saída: $BUILDS/build-<n>-<ps>/ (padrão: build/ na raiz, ignorado pelo git).
set -eu
source "$(dirname "$0")/sessao.sh"
PS=$1; shift
for M in "$@"; do
  N=${NUM[$M]}
  FLAGS="-DMECANISMO_AUTH=$N -DWIFI_PS_EXPERIMENTO=$PS"
  "$CLI" compile --fqbn "$FQBN" \
    --build-property "compiler.cpp.extra_flags=$FLAGS" \
    --build-property "compiler.c.extra_flags=$FLAGS" \
    --output-dir "$BUILDS/build-$N-$PS" "$R/firmware/esp32_autenticador_mqtt"
  echo "build-$N-$PS ($M): bin_sha256=$(bin_sha "$N" "$PS")"
done
