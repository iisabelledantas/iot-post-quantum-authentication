// fase1_spike_mldsa.ino
//
// Sketch 4 da Fase 1 — spike de viabilidade do ML-DSA-44.
//
// *** ATENCAO — LEIA ANTES DE COMPILAR ***
// Diferente dos sketches de HMAC e Ed25519, eu NAO consegui confirmar o
// nome exato das funcoes publicas da biblioteca Arduino candidata
// (`mldsa`, repositorio NeuraiProject/mldsa-esp32). A pesquisa confirmou
// que essa biblioteca existe, lista arquitetura "esp32" e promete
// keygen/sign/verify para ML-DSA-44/65/87, mas nao fui capaz de abrir o
// cabeçalho (.h) real dela para citar os nomes de funcao com confianca.
//
// Por isso, este arquivo e um ESQUELETO com os pontos exatos que voce
// precisa preencher depois de instalar a biblioteca e abrir seu .h (os
// nomes abaixo sao suposicoes plausiveis, marcadas como TODO, nao fatos
// verificados):
//
//   1. Instale a biblioteca (Library Manager do Arduino, procurando por
//      "mldsa", ou manualmente a partir do repositorio do autor).
//   2. Abra o(s) arquivo(s) .h instalado(s) em
//      ~/Arduino/libraries/mldsa*/src/ (ou equivalente do seu SO) e
//      procure as funcoes de keygen, sign e verify.
//   3. Substitua cada bloco "// TODO" abaixo pela chamada real.
//   4. Se a biblioteca nao compilar ou os nomes forem muito diferentes do
//      suposto aqui, va para o PLANO B descrito em NOTAS.md, nesta mesma
//      pasta (compilar o PQClean como fallback).
//
// Tamanhos esperados pela FIPS 204 para ML-DSA-44 (estes sim sao valores
// confirmados pela norma, nao suposicoes): chave publica = 1312 bytes,
// chave privada = 2560 bytes, assinatura = 2420 bytes.

#include "../common/metrics_helper.h"

// TODO: inclua aqui o cabeçalho real da biblioteca, por exemplo:
// #include <mldsa.h>
// ou o caminho que o Library Manager tiver instalado.

#define MLDSA44_PUBLICKEY_BYTES  1312
#define MLDSA44_SECRETKEY_BYTES  2560
#define MLDSA44_SIGNATURE_BYTES  2420

const char *MENSAGEM_TESTE = "mensagem fixa para o spike de ML-DSA-44";

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println(F("=== Fase 1 - spike ML-DSA-44 ==="));
  metrics_print_header();

  static uint8_t pk[MLDSA44_PUBLICKEY_BYTES];
  static uint8_t sk[MLDSA44_SECRETKEY_BYTES];
  static uint8_t assinatura[MLDSA44_SIGNATURE_BYTES];
  size_t assinatura_len = 0;

  metrics_print_heap_now("antes do keygen");

  int64_t t0 = esp_timer_get_time();
  // TODO: substituir pela chamada real de keygen da biblioteca escolhida.
  // Exemplo de assinatura plausivel (NAO confirmada):
  //   int rc = mldsa44_keypair(pk, sk);
  //   if (rc != 0) { Serial.println(F("ERRO no keygen")); return; }
  Serial.println(F("TODO: chamar a funcao real de keygen aqui (ver comentarios no topo do arquivo)"));
  int64_t t1 = esp_timer_get_time();
  metrics_print_sample("mldsa44_keygen", t1 - t0);
  metrics_print_heap_now("depois do keygen");

  t0 = esp_timer_get_time();
  // TODO: substituir pela chamada real de assinatura.
  // Exemplo plausivel (NAO confirmada):
  //   int rc = mldsa44_sign(assinatura, &assinatura_len,
  //                         (const uint8_t*)MENSAGEM_TESTE, strlen(MENSAGEM_TESTE),
  //                         sk);
  Serial.println(F("TODO: chamar a funcao real de assinatura aqui"));
  t1 = esp_timer_get_time();
  metrics_print_sample("mldsa44_sign", t1 - t0);

  t0 = esp_timer_get_time();
  // TODO: substituir pela chamada real de verificacao.
  // Exemplo plausivel (NAO confirmada):
  //   int ok = mldsa44_verify(assinatura, assinatura_len,
  //                          (const uint8_t*)MENSAGEM_TESTE, strlen(MENSAGEM_TESTE),
  //                          pk);
  Serial.println(F("TODO: chamar a funcao real de verificacao aqui"));
  t1 = esp_timer_get_time();
  metrics_print_sample("mldsa44_verify", t1 - t0);

  Serial.println(F("Spike incompleto ate as chamadas TODO serem preenchidas."));
  Serial.println(F("Se a biblioteca nao compilar, veja NOTAS.md (plano B: PQClean)."));
}

void loop() {
  delay(5000);
}
