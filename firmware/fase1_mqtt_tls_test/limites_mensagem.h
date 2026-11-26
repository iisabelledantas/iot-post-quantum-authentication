// Limites de mensagem MQTT por mecanismo de autenticação.
//
// O comando chega como JSON: {"acao":"...","seq":N,"mac":"<hex>"}.
// O tamanho do campo hex depende do mecanismo (2 chars por byte):
//   HMAC-SHA-256 = 32 B ->   64 chars
//   Ed25519      = 64 B ->  128 chars
//   ML-DSA-44    = 2420 B -> 4840 chars (envelope > 2,4 KB: o buffer padrão
//                            do PubSubClient, 256 B, não comporta isso)
//
// Para HMAC os valores resultantes são idênticos aos que já estavam validados
// na placa (comando máx. 128 B, buffer 256 B). Para os outros mecanismos este
// arquivo só dimensiona os limites; a VERIFICAÇÃO deles ainda não existe no
// firmware (ver #error no .ino).
#pragma once
#include <stddef.h>

#define MECANISMO_HMAC_SHA256 1
#define MECANISMO_ED25519 2
#define MECANISMO_MLDSA44 3

#ifndef MECANISMO_AUTH
#define MECANISMO_AUTH MECANISMO_HMAC_SHA256
#endif

#if MECANISMO_AUTH == MECANISMO_HMAC_SHA256
constexpr size_t AUTENTICADOR_BYTES = 32;
#elif MECANISMO_AUTH == MECANISMO_ED25519
constexpr size_t AUTENTICADOR_BYTES = 64;
#elif MECANISMO_AUTH == MECANISMO_MLDSA44
constexpr size_t AUTENTICADOR_BYTES = 2420;
#else
#error "MECANISMO_AUTH desconhecido"
#endif

constexpr size_t MAC_HEX_CHARS = AUTENTICADOR_BYTES * 2;

// {"acao":"desligar","seq":4294967295,"mac":""} = 45 bytes (pior caso, sem o hex).
constexpr size_t JSON_SOBRECARGA_MAX = 45;
// Tolerância de espaços/quebras; com HMAC faz o limite total ser 128 B,
// o mesmo já testado na placa (limite-128 aceito, 129 rejeitado).
constexpr size_t FOLGA_JSON = 19;

constexpr size_t TAMANHO_MAX_COMANDO =
    JSON_SOBRECARGA_MAX + MAC_HEX_CHARS + FOLGA_JSON;

// PubSubClient guarda cabeçalho (até 5 B) + tópico (2 + 20 B) + payload.
constexpr size_t FOLGA_BUFFER_MQTT = 128;
constexpr size_t TAMANHO_BUFFER_MQTT =
    (TAMANHO_MAX_COMANDO + FOLGA_BUFFER_MQTT > 256)
        ? TAMANHO_MAX_COMANDO + FOLGA_BUFFER_MQTT
        : 256;

static_assert(TAMANHO_BUFFER_MQTT >= TAMANHO_MAX_COMANDO + 5 + 2 + 20,
              "buffer MQTT menor que cabecalho + topico + comando");
