// fase1_hello_led.ino
//
// Sketch 1 da Fase 1 — "preparação do ambiente".
// Único objetivo: confirmar que a toolchain (Arduino IDE ou PlatformIO +
// core arduino-esp32) está corretamente instalada e consegue compilar e
// gravar no ESP32 clássico (WROOM-32, Xtensa LX6), e que o GPIO do LED e a
// serial funcionam. Nenhuma biblioteca criptográfica ou de MQTT entra aqui.
//
// Ajuste LED_PIN para o pino real do seu LED, se não for o LED onboard.

#define LED_PIN 2          // GPIO2: LED onboard em muitas placas DevKit WROOM-32
#define INTERVALO_MS 500   // meio segundo ligado, meio segundo desligado

void setup() {
  Serial.begin(115200);
  delay(500); // dá tempo do monitor serial conectar
  pinMode(LED_PIN, OUTPUT);

  Serial.println();
  Serial.println(F("=== Fase 1 - hello_led ==="));
  Serial.print(F("Chip: "));
  Serial.println(ESP.getChipModel());
  Serial.print(F("Cores: "));
  Serial.println(ESP.getChipCores());
  Serial.print(F("Flash (bytes): "));
  Serial.println(ESP.getFlashChipSize());
  Serial.print(F("Heap livre no boot (bytes): "));
  Serial.println(ESP.getFreeHeap());
  Serial.println(F("Se você está vendo estas linhas e o LED pisca, a toolchain esta OK."));
}

void loop() {
  digitalWrite(LED_PIN, HIGH);
  Serial.println(F("LED: ligado"));
  delay(INTERVALO_MS);

  digitalWrite(LED_PIN, LOW);
  Serial.println(F("LED: desligado"));
  delay(INTERVALO_MS);
}
