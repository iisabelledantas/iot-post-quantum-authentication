// fase1_spike_ed25519.ino
//
// Sketch 3 da Fase 1 — spike de viabilidade do Ed25519 via libsodium.
//
// A API usada aqui (crypto_sign_keypair / crypto_sign_detached /
// crypto_sign_verify_detached) e as constantes de tamanho
// (crypto_sign_PUBLICKEYBYTES = 32, crypto_sign_SECRETKEYBYTES = 64,
// crypto_sign_BYTES = 64) fazem parte da API pública e estável do
// libsodium, documentada em https://doc.libsodium.org/public-key_cryptography/public-key_signatures
//
// O QUE AINDA PRECISA SER VALIDADO POR VOCÊ (é exatamente o objetivo deste
// spike): como fazer esse #include <sodium.h> compilar e linkar dentro do
// seu projeto Arduino/arduino-esp32. O port oficial da Espressif
// (componente "espressif/libsodium") é distribuído pelo ESP-IDF Component
// Manager, não pelo Arduino Library Manager. Duas rotas possíveis:
//
//   (a) Migrar este sketch para "Arduino como componente do ESP-IDF"
//       (idf.py create-project + adicionar arduino-esp32 e
//       espressif/libsodium como componentes), ou usar PlatformIO com
//       platform = espressif32 e framework = arduino, espidf combinados.
//   (b) Se (a) se mostrar complicado demais para o escopo deste
//       experimento, compilar como alternativa as fontes de referência do
//       Ed25519 do PQClean ou do Monocypher (que não dependem do
//       component manager) diretamente dentro da pasta deste sketch, e
//       adaptar as chamadas abaixo para a API dessa biblioteca.
//
// Se nenhuma das duas rotas funcionar rapidamente, documente isso em
// docs/notas_fase1.md e trate como uma decisão em aberto antes da Fase 4.

#include <sodium.h>
#include "../common/metrics_helper.h"

// Vetor de teste fixo (não é um vetor oficial do RFC 8032, apenas uma
// mensagem fixa para comparar geração/assinatura/verificação de forma
// determinística entre o ESP32 e uma implementação de referência em
// Python, ex.: PyNaCl, durante o spike).
const char *MENSAGEM_TESTE = "mensagem fixa para o spike de Ed25519";

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println(F("=== Fase 1 - spike Ed25519 (libsodium) ==="));
  metrics_print_header();

  if (sodium_init() < 0) {
    Serial.println(F("ERRO: sodium_init() falhou. libsodium nao inicializou."));
    return;
  }

  uint8_t pk[crypto_sign_PUBLICKEYBYTES]; // 32 bytes
  uint8_t sk[crypto_sign_SECRETKEYBYTES]; // 64 bytes
  uint8_t assinatura[crypto_sign_BYTES];  // 64 bytes
  unsigned long long assinatura_len = 0;

  metrics_print_heap_now("antes do keygen");
  int64_t t0 = esp_timer_get_time();
  crypto_sign_keypair(pk, sk);
  int64_t t1 = esp_timer_get_time();
  metrics_print_sample("ed25519_keygen", t1 - t0);
  metrics_print_heap_now("depois do keygen");

  metrics_print_hex("chave publica", pk, sizeof(pk));

  t0 = esp_timer_get_time();
  crypto_sign_detached(
    assinatura, &assinatura_len,
    (const unsigned char *)MENSAGEM_TESTE, strlen(MENSAGEM_TESTE),
    sk
  );
  t1 = esp_timer_get_time();
  metrics_print_sample("ed25519_sign", t1 - t0);
  metrics_print_hex("assinatura", assinatura, assinatura_len);

  t0 = esp_timer_get_time();
  int ok = crypto_sign_verify_detached(
    assinatura,
    (const unsigned char *)MENSAGEM_TESTE, strlen(MENSAGEM_TESTE),
    pk
  );
  t1 = esp_timer_get_time();
  metrics_print_sample("ed25519_verify_valida", t1 - t0);

  Serial.print(F("Verificacao da assinatura valida: "));
  Serial.println(ok == 0 ? F("OK (aceita)") : F("FALHOU (deveria aceitar)"));

  // Teste negativo: adultera um byte da assinatura e confirma rejeicao.
  assinatura[0] ^= 0xFF;
  t0 = esp_timer_get_time();
  int ok_adulterada = crypto_sign_verify_detached(
    assinatura,
    (const unsigned char *)MENSAGEM_TESTE, strlen(MENSAGEM_TESTE),
    pk
  );
  t1 = esp_timer_get_time();
  metrics_print_sample("ed25519_verify_adulterada", t1 - t0);

  Serial.print(F("Verificacao da assinatura ADULTERADA: "));
  Serial.println(ok_adulterada != 0 ? F("OK (rejeitada, como esperado)") : F("FALHOU (aceitou algo invalido!)"));

  Serial.println(F("Spike concluido."));
}

void loop() {
  delay(5000);
}
