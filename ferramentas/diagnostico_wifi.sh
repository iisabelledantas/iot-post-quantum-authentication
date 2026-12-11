#!/usr/bin/env bash
# Diagnóstico HMAC do modo de economia de energia do Wi-Fi (analisado à parte
# da coleta principal): 50 publicações por combinação de modo e intervalo.
#   A: WIFI_PS_MIN_MODEM, 3000 ms    B: WIFI_PS_MIN_MODEM, 50 ms
#   C: WIFI_PS_NONE,      3000 ms    D: WIFI_PS_NONE,      50 ms
# Pré-requisitos: ferramentas/compilar_firmware.sh 1 hmac  e  ... 0 hmac; broker no ar.
set -u
source "$(dirname "$0")/sessao.sh"
cd "$R/emissor"
M=hmac; N=1
mkdir -p "$BASE/diagnostico/min_modem" "$BASE/diagnostico/none"

argumentos() { # <ps> <modo>
  ARGS=(--host "$HOST" --port 8883 --sessao "$SESSAO" --rede "$REDE" --versao-firmware "${COMMIT};auth=$N;ps=$1" --core-esp32 "$CORE" --bibliotecas-firmware "$LIBS" --id-chave "${CHAVE[$M]}" --wifi-ps "$2" --sha-hw-config "$SHA")
}
rodada() { # <rotulo> <modo> <log> -- comando
  local rot=$1 modo=$2 log=$3; shift 3
  echo; echo "### rodada $rot ($(date -Is))"
  $RUN "$modo" "$log" -- "$@" || { echo "### rodada $rot falhou (rc=$?); parando"; exit 1; }
}
obs() { echo "HMAC diagnóstico $1; $OBS_BASE"; }

gravar "$N" 1; argumentos 1 min_modem
rodada smoke_min_modem min_modem "$BASE/diagnostico/serial_smoke_min_modem.log" \
  "$PY" executar_rodada_metricas.py hmac "${ARGS[@]}" --tipo-coleta diagnostico --repeticoes 2 --csv "$BASE/diagnostico/smoke_hmac_min_modem.csv"
rodada A min_modem "$BASE/diagnostico/min_modem/serial_A_isolado.log" \
  "$PY" executar_experimento_acumulo.py hmac isolado "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/min_modem" --repeticoes 50 --intervalo-ms 3000 --espera-cauda 60 --observacoes "$(obs A)"
rodada B min_modem "$BASE/diagnostico/min_modem/serial_B_sequencia.log" \
  "$PY" executar_experimento_acumulo.py hmac sequencia "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/min_modem" --repeticoes 50 --intervalo-ms 50 --espera-cauda 60 --observacoes "$(obs B)"

gravar "$N" 0; argumentos 0 none
rodada C none "$BASE/diagnostico/none/serial_C_isolado.log" \
  "$PY" executar_experimento_acumulo.py hmac isolado "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/none" --repeticoes 50 --intervalo-ms 3000 --espera-cauda 60 --observacoes "$(obs C)"
rodada D none "$BASE/diagnostico/none/serial_D_sequencia.log" \
  "$PY" executar_experimento_acumulo.py hmac sequencia "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/none" --repeticoes 50 --intervalo-ms 50 --espera-cauda 60 --observacoes "$(obs D)"
