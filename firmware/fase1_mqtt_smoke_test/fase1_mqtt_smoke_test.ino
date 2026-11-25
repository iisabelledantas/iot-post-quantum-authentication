// fase1_mqtt_smoke_test.ino
//
// Sketch 5 da Fase 1 — confirma que o ESP32 consegue publicar e assinar
// topicos no Mosquitto local, em texto puro (SEM TLS e SEM nenhuma
// autenticacao de aplicacao). TLS entra na Fase 2; HMAC/Ed25519/ML-DSA-44
// entram a partir da Fase 4/5. Este sketch existe só para validar o
// transporte basico.
//
// Biblioteca necessaria: PubSubClient (Library Manager do Arduino).
//
// Antes de gravar, ajuste SSID/SENHA/IP_DO_BROKER abaixo.
// Suba o broker com:
//   mosquitto -c mosquitto/mosquitto_fase1.conf -v

#include <WiFi.h>
#include <PubSubClient.h>

const char *WIFI_SSID  = "SUA_REDE_AQUI";
const char *WIFI_SENHA = "SUA_SENHA_AQUI";
const char *MQTT_HOST  = "192.168.0.100"; // IP do PC rodando o Mosquitto
const uint16_t MQTT_PORT = 1883;          // sem TLS neste smoke test

const char *TOPICO_COMANDOS = "comandos/esp32-teste";
const char *TOPICO_STATUS   = "status/esp32-teste";

WiFiClient espClient;
PubSubClient mqtt(espClient);

void callback_mqtt(char *topico, byte *payload, unsigned int tamanho) {
  Serial.print(F("[mqtt] mensagem recebida em "));
  Serial.print(topico);
  Serial.print(F(" ("));
  Serial.print(tamanho);
  Serial.println(F(" bytes)"));

  Serial.print(F("conteudo: "));
  for (unsigned int i = 0; i < tamanho; i++) Serial.print((char)payload[i]);
  Serial.println();

  // Smoke test: qualquer mensagem recebida em "comandos/..." gera uma
  // confirmacao simples em "status/...". Nenhuma verificacao de
  // autenticidade acontece aqui ainda.
  mqtt.publish(TOPICO_STATUS, "recebido-sem-autenticacao");
}

void conectar_wifi() {
  Serial.print(F("Conectando ao Wi-Fi"));
  WiFi.begin(WIFI_SSID, WIFI_SENHA);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print('.');
  }
  Serial.println();
  Serial.print(F("Wi-Fi conectado, IP: "));
  Serial.println(WiFi.localIP());
}

void conectar_mqtt() {
  while (!mqtt.connected()) {
    Serial.print(F("Conectando ao broker MQTT..."));
    String client_id = "esp32-smoke-" + String((uint32_t)ESP.getEfuseMac(), HEX);
    if (mqtt.connect(client_id.c_str())) {
      Serial.println(F(" conectado."));
      mqtt.subscribe(TOPICO_COMANDOS);
      Serial.print(F("Inscrito em: "));
      Serial.println(TOPICO_COMANDOS);
    } else {
      Serial.print(F(" falhou, rc="));
      Serial.print(mqtt.state());
      Serial.println(F(" tentando de novo em 2s"));
      delay(2000);
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println(F("=== Fase 1 - smoke test MQTT (sem TLS, sem autenticacao) ==="));

  conectar_wifi();

  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setCallback(callback_mqtt);
  // NOTA (Fase 2): quando a assinatura ML-DSA-44 entrar no payload, este
  // buffer precisara ser aumentado, por exemplo para 3072 ou 4096 bytes,
  // com mqtt.setBufferSize(3072). O valor padrao da PubSubClient e so
  // 256 bytes.
}

void loop() {
  if (!mqtt.connected()) {
    conectar_mqtt();
  }
  mqtt.loop();
}
