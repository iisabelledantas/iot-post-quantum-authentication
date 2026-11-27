# Autenticação de comandos MQTT no ESP32: HMAC-SHA-256 × Ed25519 × ML-DSA-44

Bancada experimental que compara três mecanismos de autenticação de comandos em um ESP32 que recebe comandos via MQTT sobre TLS.

## 1. Visão geral

O TLS protege o canal até o broker, mas não impede que qualquer cliente conectado publique comandos. Aqui, cada comando leva um MAC ou uma assinatura, e o ESP32 só o executa se o autenticador for válido e a sequência for maior que a última aceita (anti-replay).

| Mecanismo | Tipo | Autenticador | Chave na placa |
|---|---|---|---|
| HMAC-SHA-256 | Simétrico | 32 B | Segredo de 32 B |
| Ed25519 | Assinatura clássica | 64 B | Pública, 32 B |
| ML-DSA-44 | Assinatura pós-quântica | 2420 B | Pública, 1312 B |

Métricas medidas:

- **No ESP32:** tempo de verificação, heap mínimo, pico de pilha e tamanho da mensagem.
- **No emissor:** latência (mediana e p95) e proporção de comandos sem resposta.

## 2. Arquitetura

```mermaid
flowchart LR
    E[Emissor Python] -- comandos/esp32-teste --> B[Mosquitto TLS :8883]
    B --> M[ESP32]
    M --> V{Autenticador válido?}
    V -- não --> R[Rejeita]
    V -- sim --> S{seq > última?}
    S -- não --> R
    S -- sim --> G[GPIO 26]
    G --> C[Publica status e métricas]
    R --> C
    C -- status/ e metricas/esp32-teste --> B --> E
```

| Componente | Pasta | Função |
|---|---|---|
| Emissor | [emissor/](emissor/) | Gera as chaves, assina e publica comandos, executa os experimentos e grava os CSVs. |
| Broker | [mosquitto/](mosquitto/) | Mosquitto com TLS 1.2 e CA própria. |
| Firmware | [firmware/esp32_autenticador_mqtt/](firmware/esp32_autenticador_mqtt/) | Verifica o comando, aplica o anti-replay, aciona o GPIO e publica o status e as métricas. |

Cada build do firmware contém um único mecanismo, definido por `MECANISMO_AUTH`.

## 3. Tecnologias

- **Emissor:** Python 3 com `paho-mqtt`, `cryptography` (Ed25519) e `dilithium-py` (ML-DSA-44).
- **Firmware:** core Arduino-ESP32 4.x (PSA Crypto para HMAC), PubSubClient, Monocypher (Ed25519, já incluído na pasta do sketch) e a biblioteca Arduino `mldsa`.
- **Broker:** Eclipse Mosquitto e OpenSSL.

## 4. Pré-requisitos

- Python 3 (validado com a versão 3.12).
- Mosquitto, nativo ou via Docker.
- Arduino IDE ou `arduino-cli` com o core esp32 4.x e as bibliotecas `PubSubClient` e `mldsa`.
- ESP32 com um LED no GPIO 26.
- Wi-Fi de 2,4 GHz com acesso à internet (o ESP32 precisa de NTP para validar o certificado).

## 5. Execução

**Broker:**

```bash
docker run --rm -p 8883:8883 -v "$PWD/mosquitto:/mosquitto/config" \
  eclipse-mosquitto mosquitto -c /mosquitto/config/mosquitto_tls.conf
```

**ESP32:** ligue a placa e aguarde a mensagem `conectado.` no monitor serial.

**Emissor:** passe sempre `--host <IP do broker>`.

```bash
# 1 comando legítimo
python3 testar_verificador_mqtt.py {hmac|ed25519|mldsa44} {ligar|desligar} <seq> --host <IP>

# Matriz de ataques (legítimo, adulterado, chave não autorizada, replay)
python3 executar_matriz_ataques.py {hmac|ed25519|mldsa44} --host <IP>

# Rodada de métricas
python3 executar_rodada_metricas.py {hmac|ed25519|mldsa44} --host <IP> --repeticoes 50

# Experimento de acúmulo (intervalo padrão: 3000 ms isolado, 50 ms sequência)
python3 executar_experimento_acumulo.py {hmac|ed25519|mldsa44} {isolado|sequencia} --host <IP>
```

Os resultados vão para `emissor/dados/`. Antes de cada rodada:

- o mecanismo passado ao script deve ser o mesmo gravado na placa;
- reinicie a placa, porque a última sequência aceita fica só na RAM. Como alternativa, use `--sequencia-inicial`.

## 6. Fluxo

1. O emissor monta o payload canônico de 9 bytes: `>IBI` = `device_id` (1), operação (`1` = ligar, `0` = desligar) e sequência.
2. Calcula o MAC ou a assinatura sobre esse payload e publica em `comandos/esp32-teste`:
   ```json
   {"acao":"ligar","seq":1,"mac":"<hex>"}
   ```
3. O ESP32 valida o JSON (`formato-invalido`), depois o autenticador (`autenticacao-invalida`), depois a sequência (`sequencia-invalida` se `seq` ≤ última aceita).
4. Se tudo for válido, aciona o GPIO 26 e publica em `status/esp32-teste`:
   ```json
   {"resultado":"aceito","detalhe":"ligar","seq":1}
   ```
5. Publica as métricas em `metricas/esp32-teste`:
   ```json
   {"mecanismo":"...","seq":1,"tempo_verificacao_us":0,"heap_min":0,"pilha_pico":0,"tamanho_msg":0}
   ```
6. O emissor associa o status e as métricas ao comando pelo `seq` e calcula a latência.

## 7. Configurações

O emissor não usa variáveis de ambiente: os parâmetros vêm por linha de comando, e os caminhos de chaves e CA estão fixos no código.

**Firmware ([esp32_autenticador_mqtt.ino](firmware/esp32_autenticador_mqtt/esp32_autenticador_mqtt.ino)):**

| Constante | Descrição |
|---|---|
| `WIFI_SSID`, `WIFI_SENHA` | Rede Wi-Fi. Não faça commit de valores reais. |
| `MQTT_HOST`, `MQTT_PORT` | IP do broker (precisa estar no SAN do certificado) e porta (8883). |
| `CERTIFICADO_VALIDO_DESDE` | Data mínima, em epoch, que o relógio precisa atingir antes da conexão TLS. |
| `LED_PIN` | GPIO acionado (26). |

**Limites por mecanismo ([limites_mensagem.h](firmware/esp32_autenticador_mqtt/limites_mensagem.h)):**

| `MECANISMO_AUTH` | Tamanho máximo do comando | Buffer MQTT |
|---|---|---|
| HMAC (1, padrão) | 128 B | 256 B |
| Ed25519 (2) | 192 B | 320 B |
| ML-DSA-44 (3) | 4904 B | 5032 B |

**Broker:** porta 8883, TLS 1.2 e `allow_anonymous true`. A autorização é feita pelo MAC ou pela assinatura do comando, não pelo broker.

**Segurança:** as chaves em `emissor/keys/` e `mosquitto/certs/` são apenas de teste. O `.gitignore` já exclui `*.key`, `*.bin` e os arquivos de segredos.
