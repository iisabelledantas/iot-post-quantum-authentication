// Controle do LED por MQTT com TLS no broker Mosquitto, porta 8883.
// Configure o Wi-Fi e o IP do PC antes de gravar.

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <psa/crypto.h>

#include "tls_ca.h"
#include "auth_keys.h"
#include "limites_mensagem.h"

// O sketch compila com exatamente um autenticador. HMAC-SHA-256 usa a API PSA
// Crypto do Arduino-ESP32 4.x (ESP-IDF 6); o spike fase1_spike_hmac registra o
// mesmo algoritmo via mbedTLS nas versões anteriores do core.
#if MECANISMO_AUTH != MECANISMO_HMAC_SHA256
#error "Este sketch suporta apenas MECANISMO_HMAC_SHA256 nesta build"
#endif

const char *WIFI_SSID = "SUA_REDE_2_4_GHZ";
const char *WIFI_SENHA = "SUA_SENHA_AQUI";
const char *MQTT_HOST = "172.20.10.5";
const uint16_t MQTT_PORT = 8883;
const time_t CERTIFICADO_VALIDO_DESDE = 1795616362;

const char *TOPICO_COMANDOS = "comandos/esp32-teste";
const char *TOPICO_STATUS = "status/esp32-teste";
const uint8_t LED_PIN = 26;
// TAMANHO_MAX_COMANDO e TAMANHO_BUFFER_MQTT vêm de limites_mensagem.h
// (dimensionados por mecanismo; HMAC = 128 B / 256 B, como já validado).

WiFiClientSecure tlsClient;
PubSubClient mqtt(tlsClient);
bool hora_sincronizada = false;
uint32_t ultimaSequencia = 0;
bool cryptoPronto = false;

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

bool verificarAutenticador(const Comando &comando) {
  uint8_t recebido[AUTENTICADOR_BYTES];
  if (!decodificarMac(comando.macHex, recebido)) return false;

  // Formato canônico compartilhado com emissor/protocolo.py: >IBI.
  const uint8_t operacao = comando.ligar ? 0x01 : 0x00;
  uint8_t canonico[9] = {
      0, 0, 0, 1, operacao,
      static_cast<uint8_t>(comando.sequencia >> 24),
      static_cast<uint8_t>(comando.sequencia >> 16),
      static_cast<uint8_t>(comando.sequencia >> 8),
      static_cast<uint8_t>(comando.sequencia)};
  if (!cryptoPronto) return false;

  psa_key_attributes_t atributos = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&atributos, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&atributos, sizeof(HMAC_SEGREDO) * 8);
  psa_set_key_usage_flags(&atributos, PSA_KEY_USAGE_VERIFY_MESSAGE);
  psa_set_key_algorithm(&atributos, PSA_ALG_HMAC(PSA_ALG_SHA_256));

  psa_key_id_t chaveId = 0;
  psa_status_t status = psa_import_key(
      &atributos, HMAC_SEGREDO, sizeof(HMAC_SEGREDO), &chaveId);
  psa_reset_key_attributes(&atributos);
  if (status != PSA_SUCCESS) return false;

  status = psa_mac_verify(chaveId, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                          canonico, sizeof(canonico), recebido,
                          sizeof(recebido));
  psa_destroy_key(chaveId);
  return status == PSA_SUCCESS;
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

void callback_mqtt(char *topico, byte *payload, unsigned int tamanho) {
  if (strcmp(topico, TOPICO_COMANDOS) != 0) {
    Serial.println(F("[mqtt] mensagem recebida em topico inesperado"));
    return;
  }

  // static: com ML-DSA o hex tem ~4,8 KB e não deve ficar na pilha.
  static Comando comando;
  Serial.print(F("[mqtt] comando recebido ("));
  Serial.print(tamanho);
  Serial.println(F(" bytes)"));

  if (!analisarComando(payload, tamanho, comando)) {
    Serial.println(F("[mqtt] comando malformado; rejeitado"));
    publicarResultado("rejeitado", "formato-invalido", 0);
    return;
  }

  if (!verificarAutenticador(comando)) {
    Serial.println(F("[auth] autenticador HMAC invalido; comando rejeitado"));
    publicarResultado("rejeitado", "autenticacao-invalida", comando.sequencia);
    return;
  }

  if (ultimaSequencia == UINT32_MAX) {
    Serial.println(F("[mqtt] limite de sequencia atingido"));
    publicarResultado("rejeitado", "sequencia-esgotada", comando.sequencia);
    return;
  }

  if (comando.sequencia != ultimaSequencia + 1) {
    Serial.print(F("[mqtt] sequencia inesperada; esperada "));
    Serial.println(static_cast<unsigned long>(ultimaSequencia + 1));
    publicarResultado("rejeitado", "sequencia-invalida", comando.sequencia);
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

  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
  cryptoPronto = psa_crypto_init() == PSA_SUCCESS;
  if (!cryptoPronto) {
    Serial.println(F("[auth] falha ao inicializar PSA Crypto"));
  }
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
  mqtt.loop();
  delay(10);
}
