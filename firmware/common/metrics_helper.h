// metrics_helper.h
//
// Funções pequenas e reutilizáveis para medir, nos spikes da Fase 1 (e nas
// fases seguintes), exatamente as métricas de custo que o artigo promete:
// tempo de verificação, heap livre mínimo e pico de uso de pilha.
//
// Baseado nas APIs documentadas pela Espressif para ESP-IDF / arduino-esp32:
//   - esp_timer_get_time()              -> microssegundos desde o boot
//   - esp_get_minimum_free_heap_size()  -> menor heap livre já observado
//   - uxTaskGetStackHighWaterMark(NULL) -> menor espaço livre de pilha da task atual (em BYTES no ESP32)
//
// Uso típico num spike:
//
//   metrics_print_header();
//   int64_t t0 = esp_timer_get_time();
//   bool ok = minha_funcao_de_verificacao(...);
//   int64_t t1 = esp_timer_get_time();
//   metrics_print_sample("ed25519_verify", t1 - t0);
//
#pragma once

#include <Arduino.h>
#include "esp_timer.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

// Imprime um cabeçalho CSV simples, para facilitar colar a saída da serial
// num arquivo .csv depois (consolidação vem na Fase 7/9 — aqui é só para
// já começar a observar os números durante o spike).
inline void metrics_print_header() {
  Serial.println(F("mecanismo,tempo_us,heap_min_bytes,pilha_livre_bytes"));
}

// Imprime uma amostra. Chame logo depois de medir o tempo de uma operação
// (keygen/sign/verify) para registrar, no mesmo instante, o heap mínimo e a
// pilha livre observados até aqui.
inline void metrics_print_sample(const char *mecanismo, int64_t tempo_us) {
  uint32_t heap_min = esp_get_minimum_free_heap_size();
  UBaseType_t pilha_livre = uxTaskGetStackHighWaterMark(NULL);

  Serial.print(mecanismo);
  Serial.print(',');
  Serial.print((long)tempo_us);
  Serial.print(',');
  Serial.print(heap_min);
  Serial.print(',');
  Serial.println((unsigned long)pilha_livre);
}

// Imprime o heap livre "atual" (não o mínimo histórico) — útil para ver
// quanto cada etapa (keygen, sign, verify) consome e libera.
inline void metrics_print_heap_now(const char *rotulo) {
  Serial.print(F("[heap] "));
  Serial.print(rotulo);
  Serial.print(F(": "));
  Serial.print(ESP.getFreeHeap());
  Serial.println(F(" bytes livres agora"));
}

// Imprime em hexadecimal um buffer de bytes — útil para comparar, à mão,
// uma assinatura/MAC gerada no ESP32 com uma gerada de forma independente
// (ex.: em Python) sobre a mesma entrada.
inline void metrics_print_hex(const char *rotulo, const uint8_t *buf, size_t len) {
  Serial.print(rotulo);
  Serial.print(F(" ("));
  Serial.print(len);
  Serial.print(F(" bytes): "));
  for (size_t i = 0; i < len; i++) {
    if (buf[i] < 0x10) Serial.print('0');
    Serial.print(buf[i], HEX);
  }
  Serial.println();
}
