#!/usr/bin/env bash
# Coleta complementar (resposta ao feedback da etapa): repete apenas a latência
# sequencial com o firmware instrumentado "recebimento-v1", que mede no ESP32
#   - recebimento_us      : início de mqtt.loop() até a entrada no callback
#                           (leitura do socket TLS, decifragem, parsing MQTT);
#   - serial_ant_us       : duração do print [metricas] no serial (115200 baud);
#   - pub_metricas_ant_us : duração do mqtt.publish das métricas;
#   - t_callback_us / t_fim_ant_us : relógio do ESP na entrada e no fim do
#                           callback, para reconstruir o serviço por comando.
# Para cada mecanismo: grava o build PS=0 (WIFI_PS_NONE) e executa, com a placa
# reiniciada antes de cada rodada:
#   1. teste inicial de 2 comandos (diagnóstico, fora da análise);
#   2. REPETICOES rodadas sequenciais: 200 publicações a cada 50 ms, cauda de 60 s.
# Mesmos parâmetros da latência sequencial da coleta principal; nada da coleta
# principal é sobrescrito (sessão e diretório próprios).
# Para na primeira falha (conexão/Wi-Fi não confirmados, instrumentação ausente
# no serial, ou falha do emissor). Uso:
#   ARDUINO_CLI=... BUILDS=... ferramentas/coleta_sequencial_instrumentada.sh <mecanismo> [...]
# Ordem sugerida: hmac ed25519 mldsa44 falcon512 xmss
# Pré-requisitos: chaves da sessão gravadas em auth_keys.h, builds de
# ferramentas/compilar_firmware.sh 0 ..., broker no ar, PC em $HOST.
set -u
SESSAO="${SESSAO:-sequencial_instrumentado_$(date +%Y%m%d)}"
COMMIT="${COMMIT:-$(git -C "$(dirname "$0")/.." describe --always --dirty --abbrev=40)}"
source "$(dirname "$0")/sessao.sh"
# Identificadores NÃO secretos das chaves geradas em 2026-12-17 para esta coleta
# (sha256 da chave pública, 16 hex; XMSS: impressão digital de estado_xmss.py).
declare -A CHAVE=([hmac]=hmac-20261217 [ed25519]=ed25519-a94a2eda22763cc3 [mldsa44]=mldsa44-8e3f21fa3dae2a77 [falcon512]=falcon512-7354e9b4dce44b2e [xmss]=xmss-e814303a024900d3)
REPETICOES="${REPETICOES:-3}"
INSTR="instrumentacao=recebimento-v1"
cd "$R/emissor"
PS=0; MODO=none
D="$BASE/sequencial"; S="$D/serial"
mkdir -p "$S" "$BASE/diagnostico"

rodada() { # rotulo log -- comando
  local rot=$1 log=$2; shift 2
  if [ -e "$log" ]; then echo "### $log já existe — não sobrescrevo; coleta interrompida"; exit 1; fi
  echo; echo "### $M / $rot ($(date -Is))"
  $RUN "$MODO" "$log" -- "$@"; local rc=$?
  if [ $rc -ne 0 ]; then echo "### $M / $rot FALHOU (rc=$rc) — coleta interrompida"; exit 1; fi
  if ! grep -q "$INSTR" "$log"; then echo "### $M / $rot: '$INSTR' ausente no serial — firmware errado; coleta interrompida"; exit 1; fi
}

echo "Sessão $SESSAO — firmware $COMMIT — $(date -Is)"
for M in "$@"; do
  N=${NUM[$M]}; BINSHA=$(bin_sha "$N" "$PS")
  echo; echo "################ $M (MECANISMO_AUTH=$N, PS=$PS, bin $BINSHA) — $(date -Is)"
  gravar "$N" "$PS"
  ARGS=(--host "$HOST" --port 8883 --sessao "$SESSAO" --rede "$REDE" --versao-firmware "${COMMIT};auth=$N;ps=$PS;bin_sha256=$BINSHA;$INSTR" --core-esp32 "$CORE" --bibliotecas-firmware "$LIBS" --id-chave "${CHAVE[$M]}" --wifi-ps "$MODO" --sha-hw-config "$SHA")
  [ "$M" = xmss ] && saldo_xmss
  rodada smoke "$BASE/diagnostico/serial_smoke_${M}_${MODO}.log" \
    "$PY" executar_rodada_metricas.py "$M" "${ARGS[@]}" --tipo-coleta diagnostico --repeticoes 2 --csv "$BASE/diagnostico/smoke_${M}_${MODO}.csv"
  for k in $(seq 1 "$REPETICOES"); do
    rodada "sequencia $k/$REPETICOES" "$S/${M}_sequencia_r${k}.log" \
      "$PY" executar_experimento_acumulo.py "$M" sequencia "${ARGS[@]}" --tipo-coleta principal --diretorio-saida "$D" --repeticoes 200 --intervalo-ms 50 --espera-cauda 60 --observacoes "$M sequencia instrumentada r$k/$REPETICOES; $OBS_BASE"
  done
  [ "$M" = xmss ] && saldo_xmss
  echo "################ $M concluído — $(date -Is)"
done
echo; echo "Coleta concluída — $(date -Is). Análise: $PY $R/ferramentas/analisar_sequencial_instrumentado.py $R/emissor/$D"
