#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

// Instrumentação. esp_timer_get_time() (µs, mais preciso que
// millis() para medir a verificação) e esp_get_minimum_free_heap_size()
// vêm de esp_timer.h/esp_system.h; uxTaskGetStackHighWaterMark() do
// FreeRTOS (no ESP32 retorna BYTES, diferente de outras portas FreeRTOS
// que retornam palavras).
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_err.h"
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "tls_ca.h"
#include "limites_mensagem.h"

// O sketch compila com exatamente um autenticador por vez -- troque
// MECANISMO_AUTH em limites_mensagem.h (ou defina antes deste #include,
// com -D MECANISMO_AUTH=... no build) para gerar a build de outro
// mecanismo. Cada #include abaixo só entra na build que o usa. As fontes
// de src/falcon e src/xmss são compiladas em todas as builds (o Arduino
// compila tudo em src/), mas o linker descarta o que não é referenciado:
// cada binário só contém o verificador do mecanismo selecionado.
#if MECANISMO_AUTH == MECANISMO_HMAC_SHA256
// HMAC-SHA-256 usa a API PSA Crypto do ESP-IDF (core Arduino-ESP32 3.3.11,
// ESP-IDF v5.5.5 nas coletas).
#include <psa/crypto.h>
#elif MECANISMO_AUTH == MECANISMO_ED25519
// Monocypher (monocypher.c/.h + monocypher-ed25519.c/.h), incluído na
// pasta deste sketch.
#include "monocypher.h"
#include "monocypher-ed25519.h"
#elif MECANISMO_AUTH == MECANISMO_MLDSA44
// Biblioteca Arduino "mldsa" 0.3.0 (NeuraiProject), instalada pelo Library
// Manager (pk=1312, sig=2420 bytes).
#include <MLDSA44.h>
#elif MECANISMO_AUTH == MECANISMO_FALCON512
// Referência de Thomas Pornin (MIT) em src/falcon, com FALCON_FPEMU em
#include "src/falcon/falcon.h"
#elif MECANISMO_AUTH == MECANISMO_XMSS
extern "C" {
#include "src/xmss/xmss.h"
}
#else
#error "MECANISMO_AUTH desconhecido -- ver limites_mensagem.h"
#endif

#include "auth_keys.h"

// Preencha com os dados da sua rede e do seu broker antes de gravar --
// de preferência em wifi_secrets.h (ignorado pelo git; modelo em
// wifi_secrets.h.example), para as credenciais não irem para o repositório.
// Sem esse arquivo, valem os valores vazios abaixo.
#if __has_include("wifi_secrets.h")
#include "wifi_secrets.h"
#endif
#ifndef SEGREDO_WIFI_SSID
#define SEGREDO_WIFI_SSID ""
#endif
#ifndef SEGREDO_WIFI_SENHA
#define SEGREDO_WIFI_SENHA ""
#endif
#ifndef SEGREDO_MQTT_HOST
#define SEGREDO_MQTT_HOST ""
#endif
const char *WIFI_SSID = SEGREDO_WIFI_SSID;
const char *WIFI_SENHA = SEGREDO_WIFI_SENHA;
const char *MQTT_HOST = SEGREDO_MQTT_HOST;  // IP do broker (precisa constar no SAN do certificado)
const uint16_t MQTT_PORT = 8883;
const time_t CERTIFICADO_VALIDO_DESDE = 1795737600;

const char *TOPICO_COMANDOS = "comandos/esp32-teste";
const char *TOPICO_STATUS = "status/esp32-teste";
const char *TOPICO_METRICAS = "metricas/esp32-teste";
const uint8_t LED_PIN = 26;
// TAMANHO_MAX_COMANDO e TAMANHO_BUFFER_MQTT vêm de limites_mensagem.h
// (dimensionados por mecanismo; buffer MQTT mínimo de 640 B).

WiFiClientSecure tlsClient;
PubSubClient mqtt(tlsClient);
bool hora_sincronizada = false;
uint32_t ultimaSequencia = 0;
bool cryptoPronto = false;

// Instrumentação do fluxo fora da verificação (esp_timer, µs desde o boot).
// g_inicio_loop_mqtt: início da chamada de mqtt.loop() em curso; a chamada
// que entrega um comando lê o pacote do socket TLS (recebimento + decifração
// + análise MQTT) antes de chamar callback_mqtt. As durações da impressão
// serial e da publicação das métricas de um comando só são conhecidas depois
// de montado o JSON dele, por isso são publicadas no comando SEGUINTE
// ("_ant_"), junto com o instante em que o callback anterior terminou.
int64_t g_inicio_loop_mqtt = 0;
int64_t g_fim_callback_anterior = 0;
int64_t g_serial_anterior = 0;
int64_t g_pub_metricas_anterior = 0;

struct Comando {
  bool ligar;
  uint32_t sequencia;
  char macHex[MAC_HEX_CHARS + 1];
};

int valorHex(char caractere) {
  if (caractere >= '0' && caractere <= '9') return caractere - '0';
  if (caractere >= 'a' && caractere <= 'f') return caractere - 'a' + 10;
  if (caractere >= 'A' && caractere <= 'F') return caractere - 'A' + 10;
  return -1;
}

bool decodificarMac(const char *hex, uint8_t mac[AUTENTICADOR_BYTES]) {
  if (strlen(hex) != MAC_HEX_CHARS) return false;
  for (size_t i = 0; i < AUTENTICADOR_BYTES; i++) {
    const int alto = valorHex(hex[i * 2]);
    const int baixo = valorHex(hex[i * 2 + 1]);
    if (alto < 0 || baixo < 0) return false;
    mac[i] = static_cast<uint8_t>((alto << 4) | baixo);
  }
  return true;
}

bool verificarAutenticador(const Comando &comando, TemposAuth &t) {
  // static: com ML-DSA-44 o autenticador tem 2420 bytes e não deve
  // ficar na pilha de callback_mqtt (que já reservou pouca folga).
  static uint8_t recebido[AUTENTICADOR_BYTES];
  int64_t inicio = esp_timer_get_time();
  const bool decodificado = decodificarMac(comando.macHex, recebido);
  t.decodificacao = esp_timer_get_time() - inicio;
  if (!decodificado) return false;
  inicio = esp_timer_get_time();

  // Formato canônico compartilhado com o emissor (matriz_ataques.canonico):
  // >IBI (device_id=1, operacao, sequencia), IDÊNTICO em todos os
  // mecanismos -- é o mesmo bloco de código para todos, então nenhum
  // mecanismo autentica um campo a mais ou a menos que os outros.
  const uint8_t operacao = comando.ligar ? 0x01 : 0x00;
  uint8_t canonico[9] = {
      0, 0, 0, 1, operacao,
      static_cast<uint8_t>(comando.sequencia >> 24),
      static_cast<uint8_t>(comando.sequencia >> 16),
      static_cast<uint8_t>(comando.sequencia >> 8),
      static_cast<uint8_t>(comando.sequencia)};
  t.canonizacao = esp_timer_get_time() - inicio;
  if (!cryptoPronto) return false;
  inicio = esp_timer_get_time();

#if MECANISMO_AUTH == MECANISMO_HMAC_SHA256
  psa_key_attributes_t atributos = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&atributos, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&atributos, sizeof(HMAC_SEGREDO) * 8);
  psa_set_key_usage_flags(&atributos, PSA_KEY_USAGE_VERIFY_MESSAGE);
  psa_set_key_algorithm(&atributos, PSA_ALG_HMAC(PSA_ALG_SHA_256));

  psa_key_id_t chaveId = 0;
  psa_status_t status = psa_import_key(
      &atributos, HMAC_SEGREDO, sizeof(HMAC_SEGREDO), &chaveId);
  psa_reset_key_attributes(&atributos);
  t.preparacao = esp_timer_get_time() - inicio;
  if (status != PSA_SUCCESS) return false;
  inicio = esp_timer_get_time();

  status = psa_mac_verify(chaveId, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                          canonico, sizeof(canonico), recebido,
                          sizeof(recebido));
  t.criptografico = esp_timer_get_time() - inicio;
  inicio = esp_timer_get_time();
  psa_destroy_key(chaveId);
  t.liberacao = esp_timer_get_time() - inicio;
  return status == PSA_SUCCESS;

#elif MECANISMO_AUTH == MECANISMO_ED25519
  // crypto_ed25519_check retorna 0 quando a assinatura é válida para a
  // chave pública e a mensagem dadas; qualquer outro valor é rejeição.
  const int resultado = crypto_ed25519_check(
      recebido, ED25519_CHAVE_PUBLICA, canonico, sizeof(canonico));
  t.criptografico = esp_timer_get_time() - inicio;
  return resultado == 0;

#elif MECANISMO_AUTH == MECANISMO_MLDSA44
  const bool valido = MLDSA44::verify(recebido, sizeof(recebido), canonico,
                         sizeof(canonico), MLDSA44_CHAVE_PUBLICA) == 0;
  t.criptografico = esp_timer_get_time() - inicio;
  return valido;

#elif MECANISMO_AUTH == MECANISMO_FALCON512
  // Formato PADDED explícito: com sig_type=0 a referência infere o formato
  // pelo cabeçalho e a assinatura fica maleável (falcon.h). Buffer de
  // trabalho (4097 B) estático, fora da pilha do callback.
  static uint8_t tmpFalcon[FALCON_TMPSIZE_VERIFY(9)];
  const bool valido = falcon_verify(recebido, sizeof(recebido), FALCON_SIG_PADDED,
                       FALCON512_CHAVE_PUBLICA, sizeof(FALCON512_CHAVE_PUBLICA),
                       canonico, sizeof(canonico),
                       tmpFalcon, sizeof(tmpFalcon)) == 0;
  t.criptografico = esp_timer_get_time() - inicio;
  return valido;

#elif MECANISMO_AUTH == MECANISMO_XMSS
  // xmss_sign_open() da referência recebe a assinatura "anexada"
  // (sig || mensagem) e devolve a mensagem num buffer do mesmo tamanho.
  // Ambos estáticos (2509 B cada), fora da pilha do callback. A chave pública
  // inclui o OID (68 B), de onde a referência tira os parâmetros.
  static uint8_t xmssAnexada[AUTENTICADOR_BYTES + sizeof(canonico)];
  static uint8_t xmssMensagem[AUTENTICADOR_BYTES + sizeof(canonico)];
  memcpy(xmssAnexada, recebido, AUTENTICADOR_BYTES);
  memcpy(xmssAnexada + AUTENTICADOR_BYTES, canonico, sizeof(canonico));
  t.preparacao = esp_timer_get_time() - inicio;
  inicio = esp_timer_get_time();
  unsigned long long mlen = 0;
  const int resultado = xmss_sign_open(xmssMensagem, &mlen, xmssAnexada,
                                       sizeof(xmssAnexada), XMSS_CHAVE_PUBLICA);
  t.criptografico = esp_timer_get_time() - inicio;
  return resultado == 0 && mlen == sizeof(canonico) &&
         memcmp(xmssMensagem, canonico, sizeof(canonico)) == 0;
#endif
}

void ignorarEspacos(const byte *payload, size_t tamanho, size_t &posicao) {
  while (posicao < tamanho &&
         (payload[posicao] == ' ' || payload[posicao] == '\t' ||
          payload[posicao] == '\r' || payload[posicao] == '\n')) {
    posicao++;
  }
}

bool lerStringJson(const byte *payload, size_t tamanho, size_t &posicao,
                   char *destino, size_t capacidade) {
  if (posicao >= tamanho || payload[posicao++] != '"') {
    return false;
  }

  size_t escrita = 0;
  while (posicao < tamanho && payload[posicao] != '"') {
    const byte caractere = payload[posicao++];
    if (caractere < 0x20 || caractere == '\\' ||
        escrita + 1 >= capacidade) {
      return false;
    }
    destino[escrita++] = static_cast<char>(caractere);
  }

  if (posicao >= tamanho || payload[posicao++] != '"') {
    return false;
  }
  destino[escrita] = '\0';
  return true;
}

bool lerSequenciaJson(const byte *payload, size_t tamanho, size_t &posicao,
                      uint32_t &sequencia) {
  if (posicao >= tamanho || payload[posicao] < '0' ||
      payload[posicao] > '9') {
    return false;
  }

  if (payload[posicao] == '0' && posicao + 1 < tamanho &&
      payload[posicao + 1] >= '0' && payload[posicao + 1] <= '9') {
    return false;
  }

  uint32_t valor = 0;
  do {
    const uint32_t digito = payload[posicao++] - '0';
    if (valor > (UINT32_MAX - digito) / 10) {
      return false;
    }
    valor = valor * 10 + digito;
  } while (posicao < tamanho && payload[posicao] >= '0' &&
           payload[posicao] <= '9');

  if (valor == 0) {
    return false;
  }
  sequencia = valor;
  return true;
}

bool analisarComando(const byte *payload, size_t tamanho, Comando &comando) {
  if (tamanho == 0 || tamanho > TAMANHO_MAX_COMANDO) {
    return false;
  }

  size_t posicao = 0;
  bool encontrouAcao = false;
  bool encontrouSequencia = false;
  bool encontrouMac = false;
  ignorarEspacos(payload, tamanho, posicao);
  if (posicao >= tamanho || payload[posicao++] != '{') {
    return false;
  }

  while (true) {
    char chave[16];
    ignorarEspacos(payload, tamanho, posicao);
    if (!lerStringJson(payload, tamanho, posicao, chave, sizeof(chave))) {
      return false;
    }

    ignorarEspacos(payload, tamanho, posicao);
    if (posicao >= tamanho || payload[posicao++] != ':') {
      return false;
    }
    ignorarEspacos(payload, tamanho, posicao);

    if (strcmp(chave, "acao") == 0 && !encontrouAcao) {
      char acao[16];
      if (!lerStringJson(payload, tamanho, posicao, acao, sizeof(acao))) {
        return false;
      }
      if (strcmp(acao, "ligar") == 0) {
        comando.ligar = true;
      } else if (strcmp(acao, "desligar") == 0) {
        comando.ligar = false;
      } else {
        return false;
      }
      encontrouAcao = true;
    } else if (strcmp(chave, "seq") == 0 && !encontrouSequencia) {
      if (!lerSequenciaJson(payload, tamanho, posicao, comando.sequencia)) {
        return false;
      }
      encontrouSequencia = true;
    } else if (strcmp(chave, "mac") == 0 && !encontrouMac) {
      if (!lerStringJson(payload, tamanho, posicao, comando.macHex,
                         sizeof(comando.macHex)) ||
          strlen(comando.macHex) != MAC_HEX_CHARS) {
        return false;
      }
      encontrouMac = true;
    } else {
      return false;
    }

    ignorarEspacos(payload, tamanho, posicao);
    if (posicao >= tamanho) {
      return false;
    }
    if (payload[posicao] == '}') {
      posicao++;
      break;
    }
    if (payload[posicao++] != ',') {
      return false;
    }
  }

  ignorarEspacos(payload, tamanho, posicao);
  return encontrouAcao && encontrouSequencia && encontrouMac && posicao == tamanho;
}

void publicarResultado(const char *resultado, const char *detalhe,
                       uint32_t sequencia) {
  char resposta[96];
  const int tamanho = snprintf(
      resposta, sizeof(resposta),
      "{\"resultado\":\"%s\",\"detalhe\":\"%s\",\"seq\":%lu}",
      resultado, detalhe, static_cast<unsigned long>(sequencia));
  if (tamanho < 0 || static_cast<size_t>(tamanho) >= sizeof(resposta) ||
      !mqtt.publish(TOPICO_STATUS, resposta)) {
    Serial.println(F("[mqtt] falha ao publicar resultado"));
  }
}

// Publica, por comando que chegou a passar pela verificação
// criptográfica (aceito ou rejeitado por autenticidade/sequência -- não
// para "formato-invalido", que nem chega a chamar o verificador), as
// métricas do experimento. Publicado DEPOIS de publicarResultado()
// (o emissor só escuta TOPICO_STATUS para medir latência de confirmação,
// então isso não deveria afetar essa medição) -- mantém também uma saída
// redundante via Serial, para depuração e registro das rodadas.
void publicarMetricas(uint32_t sequencia, int64_t tempo_verificacao_us,
                      size_t tamanho_msg, const TemposAuth &t, int64_t inicio_callback,
                      int64_t inicio_loop) {
  const int64_t processamento = esp_timer_get_time() - inicio_callback;
  const int64_t recebimento = inicio_callback - inicio_loop;
  const uint32_t heap_min = esp_get_minimum_free_heap_size();
  const uint32_t pilha_pico = static_cast<uint32_t>(uxTaskGetStackHighWaterMark(NULL));
  static char metricas[600];
  const int tamanho = snprintf(
      metricas, sizeof(metricas),
      "{\"mecanismo\":\"%s\",\"seq\":%lu,\"tempo_verificacao_us\":%lld,"
      "\"heap_min\":%lu,\"pilha_pico\":%lu,\"tamanho_msg\":%lu,"
      "\"parsing_us\":%lld,\"decodificacao_us\":%lld,\"canonizacao_us\":%lld,"
      "\"preparacao_us\":%lld,\"criptografico_us\":%lld,\"liberacao_us\":%lld,"
      "\"processamento_ate_ack_us\":%lld,\"recebimento_us\":%lld,"
      "\"t_callback_us\":%lld,\"serial_ant_us\":%lld,"
      "\"pub_metricas_ant_us\":%lld,\"t_fim_ant_us\":%lld}",
      MECANISMO_NOME, static_cast<unsigned long>(sequencia),
      static_cast<long long>(tempo_verificacao_us),
      static_cast<unsigned long>(heap_min),
      static_cast<unsigned long>(pilha_pico),
      static_cast<unsigned long>(tamanho_msg),
      (long long)t.parsing, (long long)t.decodificacao, (long long)t.canonizacao,
      (long long)t.preparacao, (long long)t.criptografico, (long long)t.liberacao,
      (long long)processamento, (long long)recebimento,
      (long long)inicio_callback, (long long)g_serial_anterior,
      (long long)g_pub_metricas_anterior, (long long)g_fim_callback_anterior);
  if (tamanho < 0 || static_cast<size_t>(tamanho) >= sizeof(metricas)) {
    Serial.println(F("[metricas] falha ao montar payload"));
    return;
  }
  int64_t marca = esp_timer_get_time();
  Serial.print(F("[metricas] "));
  Serial.println(metricas);
  g_serial_anterior = esp_timer_get_time() - marca;
  marca = esp_timer_get_time();
  const bool publicado = mqtt.publish(TOPICO_METRICAS, metricas);
  g_pub_metricas_anterior = esp_timer_get_time() - marca;
  if (!publicado) {
    Serial.println(F("[metricas] falha ao publicar"));
  }
  g_fim_callback_anterior = esp_timer_get_time();
}

void callback_mqtt(char *topico, byte *payload, unsigned int tamanho) {
  if (strcmp(topico, TOPICO_COMANDOS) != 0) {
    Serial.println(F("[mqtt] mensagem recebida em topico inesperado"));
    return;
  }

  const int64_t inicio_callback = esp_timer_get_time();
  const int64_t inicio_loop = g_inicio_loop_mqtt;
  TemposAuth tempos;
  // static: com ML-DSA o hex tem ~4,8 KB e não deve ficar na pilha.
  static Comando comando;
  Serial.print(F("[mqtt] comando recebido ("));
  Serial.print(tamanho);
  Serial.println(F(" bytes)"));

  const int64_t inicio_parsing = esp_timer_get_time();
  const bool formatoValido = analisarComando(payload, tamanho, comando);
  tempos.parsing = esp_timer_get_time() - inicio_parsing;
  if (!formatoValido) {
    Serial.println(F("[mqtt] comando malformado; rejeitado"));
    publicarResultado("rejeitado", "formato-invalido", 0);
    return;
  }

  // Tempo de autenticação (decodificação até liberação; esp_timer_get_time,
  // resolução de microssegundos -- mais preciso que millis() para medir
  // operações da ordem de dezenas de ms ou menos, caso do ML-DSA-44).
  const int64_t inicio_verificacao = esp_timer_get_time();
  const bool autenticadorValido = verificarAutenticador(comando, tempos);
  const int64_t tempoVerificacaoUs = esp_timer_get_time() - inicio_verificacao;

  if (!autenticadorValido) {
    // Mensagem genérica -- vale para todos os mecanismos (HMAC/Ed25519/
    // ML-DSA-44/Falcon-512/XMSS), selecionados em tempo de compilação por
    // MECANISMO_AUTH.
    Serial.println(F("[auth] autenticador invalido; comando rejeitado"));
    publicarResultado("rejeitado", "autenticacao-invalida", comando.sequencia);
    publicarMetricas(comando.sequencia, tempoVerificacaoUs, tamanho, tempos, inicio_callback, inicio_loop);
    return;
  }

  if (ultimaSequencia == UINT32_MAX) {
    Serial.println(F("[mqtt] limite de sequencia atingido"));
    publicarResultado("rejeitado", "sequencia-esgotada", comando.sequencia);
    publicarMetricas(comando.sequencia, tempoVerificacaoUs, tamanho, tempos, inicio_callback, inicio_loop);
    return;
  }

  // Anti-replay: rejeita sequencia <= ultima
  // aceita (nao exige sequencia EXATAMENTE consecutiva, para tolerar uma
  // mensagem legitima perdida no meio do caminho sem travar o sistema).
  if (comando.sequencia <= ultimaSequencia) {
    Serial.print(F("[mqtt] sequencia <= ultima aceita ("));
    Serial.print(static_cast<unsigned long>(ultimaSequencia));
    Serial.println(F("); rejeitado (replay ou fora de ordem)"));
    publicarResultado("rejeitado", "sequencia-invalida", comando.sequencia);
    publicarMetricas(comando.sequencia, tempoVerificacaoUs, tamanho, tempos, inicio_callback, inicio_loop);
    return;
  }

  digitalWrite(LED_PIN, comando.ligar ? HIGH : LOW);
  ultimaSequencia = comando.sequencia;
  Serial.print(F("[mqtt] LED "));
  Serial.print(comando.ligar ? F("ligado") : F("desligado"));
  Serial.print(F("; seq="));
  Serial.println(static_cast<unsigned long>(ultimaSequencia));
  publicarResultado("aceito", comando.ligar ? "ligar" : "desligar",
                    comando.sequencia);
  publicarMetricas(comando.sequencia, tempoVerificacaoUs, tamanho, tempos, inicio_callback, inicio_loop);
}

// Diagnostico de latencia: 0 = sem modem-sleep; 1 = modem-sleep minimo.
// O valor padrao preserva a configuracao usual do ESP32; a recoleta deve
// definir o seletor explicitamente e usar a mesma escolha nos cinco builds.
#ifndef WIFI_PS_EXPERIMENTO
#define WIFI_PS_EXPERIMENTO 1
#endif
#if WIFI_PS_EXPERIMENTO == 0
constexpr wifi_ps_type_t MODO_WIFI_EXPERIMENTO = WIFI_PS_NONE;
const char *NOME_WIFI_EXPERIMENTO = "none";
#elif WIFI_PS_EXPERIMENTO == 1
constexpr wifi_ps_type_t MODO_WIFI_EXPERIMENTO = WIFI_PS_MIN_MODEM;
const char *NOME_WIFI_EXPERIMENTO = "min_modem";
#else
#error "WIFI_PS_EXPERIMENTO deve ser 0 (NONE) ou 1 (MIN_MODEM)"
#endif

// Executado depois da conexao inicial e em cada reconexao. Nao medir com
// um modo diferente do solicitado: em caso de falha, nao iniciar MQTT.
bool configurar_e_verificar_wifi_ps() {
  esp_err_t erro = esp_wifi_set_ps(MODO_WIFI_EXPERIMENTO);
  if (erro != ESP_OK) {
    Serial.printf("[experimento] falha wifi_set_ps: %s\n", esp_err_to_name(erro));
    return false;
  }
  wifi_ps_type_t modoAtual = WIFI_PS_NONE;
  erro = esp_wifi_get_ps(&modoAtual);
  if (erro != ESP_OK || modoAtual != MODO_WIFI_EXPERIMENTO) {
    Serial.printf("[experimento] wifi_ps nao confirmado: rc=%s modo=%d\n",
                  esp_err_to_name(erro), static_cast<int>(modoAtual));
    return false;
  }
  Serial.printf("[experimento] wifi_ps=%s (%d)\n", NOME_WIFI_EXPERIMENTO,
                static_cast<int>(modoAtual));
  return true;
}

bool conectar_wifi() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(false, false);
  delay(250);

  Serial.print(F("Conectando ao Wi-Fi"));
  WiFi.begin(WIFI_SSID, WIFI_SENHA);

  const unsigned long inicio = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - inicio < 30000) {
    delay(500);
    Serial.print('.');
  }

  const wl_status_t status = WiFi.status();
  if (status != WL_CONNECTED) {
    WiFi.disconnect(false, false);
    delay(250);
    Serial.print(F("\nFalha no Wi-Fi; status="));
    Serial.println(static_cast<int>(status));
    Serial.println(F("Confira credenciais, rede 2,4 GHz e tipo de autenticacao."));
    return false;
  }

  if (!configurar_e_verificar_wifi_ps()) {
    WiFi.disconnect(false, false);
    return false;
  }

  Serial.println(F("\nWi-Fi conectado."));
  Serial.print(F("IP do ESP32: "));
  Serial.println(WiFi.localIP());
  return true;
}

bool sincronizar_hora() {
  configTime(0, 0, "time.cloudflare.com", "pool.ntp.org",
             "time.google.com");
  Serial.print(F("Sincronizando horario para validar o certificado"));

  const unsigned long inicio = millis();
  while (time(nullptr) < CERTIFICADO_VALIDO_DESDE &&
         millis() - inicio < 60000) {
    delay(500);
    Serial.print('.');
  }

  const time_t agora = time(nullptr);
  if (agora < CERTIFICADO_VALIDO_DESDE) {
    Serial.print(F("\nHorario insuficiente para validar o certificado; epoch="));
    Serial.println(static_cast<long>(agora));
    Serial.println(F("Confira se o hotspot tem internet e permite NTP (UDP/123)."));
    return false;
  }

  struct tm horario;
  localtime_r(&agora, &horario);
  char horarioFormatado[24];
  strftime(horarioFormatado, sizeof(horarioFormatado), "%Y-%m-%d %H:%M:%S",
           &horario);
  Serial.print(F("\nHorario sincronizado: "));
  Serial.println(horarioFormatado);
  return true;
}

void conectar_mqtt() {
  while (!mqtt.connected()) {
    Serial.print(F("Conectando ao broker MQTT com TLS..."));
    const String clientId =
        "esp32-tls-" + String(static_cast<uint32_t>(ESP.getEfuseMac()), HEX);

    if (mqtt.connect(clientId.c_str())) {
      Serial.println(F(" conectado."));
      if (!mqtt.subscribe(TOPICO_COMANDOS)) {
        Serial.println(F("[mqtt] falha ao assinar topico de comandos"));
      }
      if (!mqtt.publish(TOPICO_STATUS, "conectado-com-tls")) {
        Serial.println(F("[mqtt] falha ao publicar status de conexao"));
      }
      Serial.println(F("Comando: {\"acao\":\"ligar\",\"seq\":1}"));
      Serial.println(F("Use sequencias crescentes a partir de 1."));
    } else {
      Serial.print(F(" falhou, rc="));
      Serial.print(mqtt.state());
      Serial.println(F("; nova tentativa em 2 s"));
      delay(2000);
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println(F("=== Controle de LED por MQTT/TLS (porta 8883) ==="));
  Serial.printf("[experimento] mecanismo=%s idf=%s\n", MECANISMO_NOME,
                esp_get_idf_version());
#if defined(CONFIG_MBEDTLS_HARDWARE_SHA) && CONFIG_MBEDTLS_HARDWARE_SHA
  Serial.println(F("[experimento] sha_hw_config=1"));
#else
  Serial.println(F("[experimento] sha_hw_config=0"));
#endif
  Serial.println(F("[experimento] instrumentacao=recebimento-v1"));
  // Este indicador descreve a configuracao do SDK, nao o uso efetivo do
  // acelerador por uma biblioteca ou por cada chamada criptografica.

  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
#if MECANISMO_AUTH == MECANISMO_HMAC_SHA256
  cryptoPronto = psa_crypto_init() == PSA_SUCCESS;
  if (!cryptoPronto) {
    Serial.println(F("[auth] falha ao inicializar PSA Crypto"));
  }
#else
  // Monocypher, a biblioteca mldsa e as referências Falcon/XMSS não têm
  // uma etapa de inicialização global equivalente ao PSA Crypto.
  cryptoPronto = true;
#endif
  tlsClient.setCACert(BROKER_CA_CERT);
  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setCallback(callback_mqtt);
  mqtt.setSocketTimeout(10);
  if (!mqtt.setBufferSize(TAMANHO_BUFFER_MQTT)) {
    Serial.println(F("[mqtt] nao foi possivel ajustar o buffer MQTT"));
  }

  if (conectar_wifi()) {
    hora_sincronizada = sincronizar_hora();
  }

  Serial.print(F("Broker: "));
  Serial.print(MQTT_HOST);
  Serial.print(':');
  Serial.println(MQTT_PORT);
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println(F("Wi-Fi desconectado; tentando reconectar."));
    hora_sincronizada = false;
    mqtt.disconnect();
    if (!conectar_wifi()) {
      delay(2000);
      return;
    }
  }

  if (!hora_sincronizada) {
    hora_sincronizada = sincronizar_hora();
    if (!hora_sincronizada) {
      delay(2000);
      return;
    }
  }

  if (!mqtt.connected()) {
    conectar_mqtt();
  }
  g_inicio_loop_mqtt = esp_timer_get_time();
  mqtt.loop();
  delay(10);
}
