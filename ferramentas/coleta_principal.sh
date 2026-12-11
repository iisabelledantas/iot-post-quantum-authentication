#!/usr/bin/env bash
# Coleta principal: para cada mecanismo, grava o build PS=0 (WIFI_PS_NONE) e
# executa, com a placa reiniciada antes de cada rodada:
#   1. teste inicial de 2 comandos (diagnóstico, fora da análise)
#   2. matriz de ataques (4 casos)
#   3. caracterização: 50 comandos, pausa de 1000 ms
#   4. latência isolada: 200 publicações a cada 3000 ms, cauda de 60 s
#   5. latência sequencial: 200 publicações a cada 50 ms, cauda de 60 s
# Para na primeira falha (incluindo divergência na matriz ou modo Wi-Fi não
# confirmado no serial). Uso: ferramentas/coleta_principal.sh <mecanismo> [...]
# Ordem usada no artigo: hmac ed25519 mldsa44 falcon512 xmss
# Pré-requisitos: builds de ferramentas/compilar_firmware.sh 0 ..., broker no ar.
set -u
source "$(dirname "$0")/sessao.sh"
cd "$R/emissor"
PS=0; MODO=none
mkdir -p "$BASE/principal/serial" "$BASE/diagnostico"

rodada() { # rotulo log -- comando
  local rot=$1 log=$2; shift 2
  echo; echo "### $M / $rot ($(date -Is))"
  $RUN "$MODO" "$log" -- "$@"; local rc=$?
  if [ $rc -ne 0 ]; then echo "### $M / $rot FALHOU (rc=$rc) — coleta interrompida"; exit 1; fi
}

for M in "$@"; do
  N=${NUM[$M]}; BINSHA=$(bin_sha "$N" "$PS")
  echo; echo "################ $M (MECANISMO_AUTH=$N, PS=$PS, bin $BINSHA) — $(date -Is)"
  gravar "$N" "$PS"
  ARGS=(--host "$HOST" --port 8883 --sessao "$SESSAO" --rede "$REDE" --versao-firmware "${COMMIT};auth=$N;ps=$PS;bin_sha256=$BINSHA" --core-esp32 "$CORE" --bibliotecas-firmware "$LIBS" --id-chave "${CHAVE[$M]}" --wifi-ps "$MODO" --sha-hw-config "$SHA")
  [ "$M" = xmss ] && saldo_xmss
  S="$BASE/principal/serial"
  rodada smoke "$BASE/diagnostico/serial_smoke_${M}_${MODO}.log" \
    "$PY" executar_rodada_metricas.py "$M" "${ARGS[@]}" --tipo-coleta diagnostico --repeticoes 2 --csv "$BASE/diagnostico/smoke_${M}_${MODO}.csv"
  rodada matriz "$S/${M}_matriz.log" \
    "$PY" executar_matriz_ataques.py "$M" "${ARGS[@]}" --tipo-coleta principal --csv "$BASE/principal/matriz_${M}.csv"
  rodada metricas "$S/${M}_metricas.log" \
    "$PY" executar_rodada_metricas.py "$M" "${ARGS[@]}" --tipo-coleta principal --repeticoes 50 --intervalo-ms 1000 --csv "$BASE/principal/metricas_${M}.csv"
  rodada isolado "$S/${M}_isolado.log" \
    "$PY" executar_experimento_acumulo.py "$M" isolado "${ARGS[@]}" --tipo-coleta principal --diretorio-saida "$BASE/principal" --repeticoes 200 --intervalo-ms 3000 --espera-cauda 60 --observacoes "$M isolado; $OBS_BASE"
  rodada sequencia "$S/${M}_sequencia.log" \
    "$PY" executar_experimento_acumulo.py "$M" sequencia "${ARGS[@]}" --tipo-coleta principal --diretorio-saida "$BASE/principal" --repeticoes 200 --intervalo-ms 50 --espera-cauda 60 --observacoes "$M sequencia; $OBS_BASE"
  [ "$M" = xmss ] && saldo_xmss
  echo "################ $M concluído — $(date -Is)"
done
