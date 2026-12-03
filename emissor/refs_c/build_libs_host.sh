#!/usr/bin/env bash
# Compila as implementações de referência (terceiros/) como bibliotecas
# compartilhadas para o emissor Python (via ctypes). Etapa 2 da análise de
# viabilidade e usado na integração (etapa 4): o PC usa exatamente o mesmo
# código C que o ESP32 verifica.
#
# Requisitos: gcc, libm e libcrypto (OpenSSL; xmss-reference usa SHA-256/512).
# Saída: emissor/refs_c/build/ (ignorado pelo git).
set -euo pipefail

AQUI="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
FALCON="$RAIZ/terceiros/Falcon-impl-20211101"
XMSS="$RAIZ/terceiros/xmss-reference"
SAIDA="$AQUI/build"
mkdir -p "$SAIDA"

CFLAGS="-O2 -fPIC -shared -Wall"

# Falcon: FPNATIVE (double do x86-64) é o padrão da referência no host; a
# assinatura precisa de ponto flutuante binary64, que o x86-64 tem.
gcc $CFLAGS -I"$FALCON" -DTAMANHOS_FALCON -o "$SAIDA/libfalcon_host.so" \
    "$FALCON"/{codec,common,falcon,fft,fpr,keygen,rng,shake,sign,vrfy}.c \
    "$AQUI/c/tamanhos.c" -lm

# XMSS: xmss_core.c (não o _fast) — o mesmo núcleo usado no ESP32.
gcc $CFLAGS -I"$XMSS" -DTAMANHOS_XMSS -o "$SAIDA/libxmss_host.so" \
    "$XMSS"/{params,hash,fips202,hash_address,randombytes,wots,xmss,xmss_core,xmss_commons,utils}.c \
    "$AQUI/c/tamanhos.c" -lcrypto

echo "ok: $SAIDA/libfalcon_host.so $SAIDA/libxmss_host.so"
