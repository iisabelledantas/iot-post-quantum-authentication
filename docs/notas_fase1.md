# Notas de execução — Fase 1

Preencha esta tabela depois de rodar cada sketch na sua placa. Ela vira a
base da seção "Riscos técnicos" do roteiro (e, mais tarde, de uma seção do
próprio artigo sobre viabilidade na plataforma escolhida).

## `fase1_hello_led`

- [ ] Compilou sem erros
- [ ] LED piscou e serial imprimiu o modelo do chip
- Observações:

## `fase1_spike_hmac`

- [ ] Compilou sem erros
- [ ] O HMAC calculado bateu com `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`
- Tempo medido (µs) para o payload de 9 bytes:
- Heap mínimo observado (bytes):
- Observações:

## `fase1_spike_ed25519`

- [ ] Compilou sem erros (qual rota usada: Arduino-como-componente-ESP-IDF / PlatformIO espidf+arduino / outra)
- [ ] Keygen funcionou
- [ ] Assinatura válida foi aceita
- [ ] Assinatura adulterada foi corretamente rejeitada
- Tempo de keygen / sign / verify (µs):
- Heap mínimo observado (bytes):
- Observações / dificuldades de build:

## `fase1_spike_mldsa`

- [ ] Biblioteca `mldsa-esp32` instalada — nomes reais das funções encontradas: ______
- [ ] Compilou sem erros
- [ ] Keygen funcionou — tamanho da chave pública obtido (deveria ser 1.312 bytes):
- [ ] Assinatura funcionou — tamanho da assinatura obtido (deveria ser 2.420 bytes):
- [ ] Verificação aceitou assinatura válida
- Tempo de keygen / sign / verify (µs):
- Heap mínimo observado (bytes) — compare com o total de ~520 KB da placa:
- Se a biblioteca Arduino NÃO funcionou: resultado do plano B (PQClean)
- Observações / dificuldades:

## `fase1_mqtt_smoke_test` + Mosquitto

- [ ] Mosquitto subiu com `mosquitto_fase1.conf`
- [ ] ESP32 conectou ao broker
- [ ] Mensagem publicada em `comandos/esp32-teste` gerou confirmação em `status/esp32-teste`
- Observações:

## `fase1_mqtt_tls_test` + Mosquitto TLS

- [x] Porta TCP 8883 acessível pelo PC e pelo ESP32
- [x] IP LAN do PC incluído no SAN do certificado do broker
- [x] ESP32 sincronizou o horário via NTP
- [x] ESP32 validou o certificado do broker com a CA local e conectou via TLS
- [x] Mensagem em `comandos/esp32-teste` gerou resposta em `status/esp32-teste`
- TLS negociado / observações: TLS 1.2 no ESP32. Comando `teste-de-comando` publicado pelo PC; resposta `recebido-com-tls` recebida em `status/esp32-teste`.

## Tarefa 3 — comando MQTT para o LED

- [x] Comando JSON válido acionou o GPIO 26 e confirmou a sequência
- [x] Comando malformado foi rejeitado sem alterar o LED
- [x] 50 confirmações verificadas
- [x] Payload válido no limite de 128 bytes testado
- [x] Payload acima do limite (129 bytes) rejeitado
- [x] Reconexão após queda do broker verificada
- Observações: 50 comandos alternados (`ligar`/`desligar`, seq 1–50) receberam `aceito`. Payload de 128 bytes aceito (seq 51); 129 bytes rejeitado como `formato-invalido` sem avançar a sequência. Após reiniciar o contêiner Mosquitto, o ESP32 reconectou e confirmou `ligar` seq 52.

## Tarefa 4 — autenticação antes do GPIO

- [x] Exemplos válidos e payloads adulterados verificados fora do MQTT com HMAC-SHA-256
- [x] Exemplos válidos e payloads adulterados verificados fora do MQTT com Ed25519
- [x] ML-DSA-44: 3/3 exemplos válidos aceitos e 3/3 payloads adulterados rejeitados (`dilithium-py` 1.5.1)
- [x] Firmware valida HMAC-SHA-256 antes de atualizar a sequência e o GPIO
- [x] Firmware publica rejeição para HMAC inválido
- [x] Teste físico ponta a ponta autenticado e captura serial/MQTT
- Observações: `ligar 1` aceito; MAC adulterado na sequência 2 rejeitado como `autenticacao-invalida`; `desligar 2` aceito. Usuário confirmou a transição física do LED. Evidência em `docs/evidencia_primeiro_e2e.md`.

## Decisão ao final da Fase 1

Com base no que foi observado acima, marque a decisão tomada para a
viabilidade do ML-DSA-44 nesta placa:

- [ ] Biblioteca `mldsa-esp32` adotada como solução definitiva
- [ ] PQClean (plano B) adotado como solução definitiva
- [ ] Ainda inconclusivo — motivo:
