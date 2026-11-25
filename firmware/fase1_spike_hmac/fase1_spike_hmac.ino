// fase1_spike_hmac.ino
//
// Sketch 2 da Fase 1 — spike de viabilidade do HMAC-SHA-256.
//
// Usa o mbedtls já embutido no core arduino-esp32 (nenhuma lib extra para
// instalar). A API usada (mbedtls_md_init/setup/hmac_starts/hmac_update/
// hmac_finish/free) é documentada e estável; este caminho é o de menor
// risco dos três mecanismos.
//
// Vetor de teste: RFC 4231, caso de teste 1.
//   key  = 20 bytes de 0x0b
//   data = "Hi There"
//   HMAC-SHA-256 esperado:
//   b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
// (conferido de forma independente em Python: hmac.new(key, data, sha256))
//
// Se o valor impresso bater com o esperado, o HMAC-SHA-256 está validado
// nesta placa.

#include "mbedtls/md.h"
#include "../common/metrics_helper.h"

void print_hmac_vector_test() {
  const uint8_t key[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b
  };
  const char *msg = "Hi There";
  uint8_t resultado[32]; // SHA-256 => 32 bytes

  mbedtls_md_context_t ctx;
  mbedtls_md_type_t md_type = MBEDTLS_MD_SHA256;

  int64_t t0 = esp_timer_get_time();

  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(md_type), 1 /* usar HMAC */);
  mbedtls_md_hmac_starts(&ctx, key, sizeof(key));
  mbedtls_md_hmac_update(&ctx, (const unsigned char *)msg, strlen(msg));
  mbedtls_md_hmac_finish(&ctx, resultado);
  mbedtls_md_free(&ctx);

  int64_t t1 = esp_timer_get_time();

  metrics_print_hex("HMAC-SHA-256 calculado", resultado, sizeof(resultado));
  Serial.println(F("Esperado (RFC 4231 caso 1):"));
  Serial.println(F("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

  metrics_print_sample("hmac_sha256_vetor_rfc4231", t1 - t0);
}

// Simula o tamanho real do payload autenticado do protocolo (device_id +
// operacao + sequencia = 9 bytes, ver Fase 5 do roteiro), para já medir o
// custo com uma chave "de produção" de 32 bytes.
void bench_hmac_payload_real() {
  uint8_t chave[32];
  for (int i = 0; i < 32; i++) chave[i] = i; // placeholder - substituir por chave provisionada de verdade

  uint8_t payload[9] = {
    0x00, 0x00, 0x00, 0x01,  // device_id (exemplo)
    0x01,                    // operacao (exemplo)
    0x00, 0x00, 0x00, 0x2A   // sequencia (exemplo)
  };
  uint8_t mac[32];

  mbedtls_md_context_t ctx;
  int64_t t0 = esp_timer_get_time();

  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, chave, sizeof(chave));
  mbedtls_md_hmac_update(&ctx, payload, sizeof(payload));
  mbedtls_md_hmac_finish(&ctx, mac);
  mbedtls_md_free(&ctx);

  int64_t t1 = esp_timer_get_time();

  metrics_print_hex("MAC do payload de exemplo", mac, sizeof(mac));
  metrics_print_sample("hmac_sha256_payload_9bytes", t1 - t0);
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println(F("=== Fase 1 - spike HMAC-SHA-256 ==="));
  metrics_print_header();

  print_hmac_vector_test();
  bench_hmac_payload_real();

  Serial.println(F("Spike concluido. Confira se o hash do vetor de teste bate com o esperado."));
}

void loop() {
  // nada a repetir; o spike roda uma vez no setup()
  delay(5000);
}
