# Autenticação de comandos MQTT no ESP32: HMAC-SHA-256 × Ed25519 × ML-DSA-44 × Falcon-512 × XMSS

Bancada experimental que compara mecanismos de autenticação de comandos em um ESP32 que recebe comandos via MQTT sobre TLS.

> Falcon-512 e XMSS foram integrados e medidos na etapa 5. O protocolo, os dados brutos e as limitações estão em [docs/viabilidade_falcon_xmss_etapa5.md](docs/viabilidade_falcon_xmss_etapa5.md). A validação do novo escopo pelo professor foi confirmada pela equipe em 2026-12-04.

## 1. Visão geral

O TLS protege o canal até o broker, mas não impede que qualquer cliente conectado publique comandos. Aqui, cada comando leva um MAC ou uma assinatura, e o ESP32 só o executa se o autenticador for válido e a sequência for maior que a última aceita (anti-replay).

| Mecanismo | Tipo | Autenticador | Chave na placa |
|---|---|---|---|
| HMAC-SHA-256 | Simétrico | 32 B | Segredo de 32 B |
| Ed25519 | Assinatura clássica | 64 B | Pública, 32 B |
| ML-DSA-44 | Assinatura pós-quântica | 2420 B | Pública, 1312 B |
| Falcon-512 | Assinatura pós-quântica (formato *padded*) | 666 B | Pública, 897 B |
| XMSS-SHA2_10_256 | Assinatura pós-quântica baseada em hash, **com estado** | 2500 B | Pública, 68 B (64 + 4 de OID) |

O XMSS exige que o emissor nunca reutilize um índice de assinatura; veja [Estado do XMSS](#estado-do-xmss).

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

- **Emissor:** Python 3 com `paho-mqtt`, `cryptography` (Ed25519) e `dilithium-py` (ML-DSA-44). Falcon-512 e XMSS usam as implementações de referência em C de [terceiros/](terceiros/) via `ctypes` ([emissor/refs_c/](emissor/refs_c/)), o mesmo código que o ESP32 verifica.
- **Firmware:** core Arduino-ESP32 (PSA Crypto para HMAC), PubSubClient, Monocypher (Ed25519, já incluído na pasta do sketch), a biblioteca Arduino `mldsa` e as referências Falcon/XMSS em `src/` do sketch.
- **Broker:** Eclipse Mosquitto e OpenSSL.

## 4. Pré-requisitos

- Python 3 (validado com a versão 3.12).
- Para Falcon-512/XMSS no emissor: `gcc` e os headers do OpenSSL (`libssl-dev`), usados por `emissor/refs_c/build_libs_host.sh`.
- Mosquitto, nativo ou via Docker.
- Arduino IDE ou `arduino-cli` com o core esp32 e as bibliotecas `PubSubClient` e `mldsa`. As cinco builds foram compiladas e testadas na placa com o core **3.3.11** (dez/2026); versões anteriores deste README citavam 4.x.
- ESP32 com um LED no GPIO 26.
- Wi-Fi de 2,4 GHz com acesso à internet (o ESP32 precisa de NTP para validar o certificado).

## 5. Execução

**Broker:**

```bash
docker run --rm -p 8883:8883 -v "$PWD/mosquitto:/mosquitto/config" \
  eclipse-mosquitto mosquitto -c /mosquitto/config/mosquitto_tls.conf
```

O container precisa ler `mosquitto/certs/server.key`: dentro dele o mosquitto roda como uid 1883. Com a chave em modo `640`, dê leitura só a esse usuário (`setfacl -m u:1883:r mosquitto/certs/server.key`). Sem isso o broker encerra com "Unable to load server key file".

**ESP32:** ligue a placa e aguarde a mensagem `conectado.` no monitor serial. Para gravar outro mecanismo sem editar arquivos:

```bash
arduino-cli compile --fqbn esp32:esp32:esp32 \
  --build-property "compiler.cpp.extra_flags=-DMECANISMO_AUTH=4" \
  --build-property "compiler.c.extra_flags=-DMECANISMO_AUTH=4" \
  firmware/esp32_autenticador_mqtt        # 4 = Falcon-512, 5 = XMSS
```

Para capturar a serial fora de um terminal (o `arduino-cli monitor` não registra nada nesse caso), use `python3 firmware/capturar_serial.py /dev/ttyUSB0 <segundos>`. Ele reinicia a placa e grava tudo a partir do boot.

**Emissor:** passe sempre `--host <IP do broker>`. Para Falcon-512/XMSS, uma vez:

```bash
emissor/refs_c/build_libs_host.sh            # compila as referências C para o ctypes
cd emissor && python3 gerar_chaves_falcon_xmss.py   # chaves + auth_keys.h (não sobrescreve sem --forcar)
```

```bash
# 1 comando legítimo
python3 testar_verificador_mqtt.py {hmac|ed25519|mldsa44|falcon512|xmss} {ligar|desligar} <seq> --host <IP>

# Matriz de ataques (legítimo, adulterado, chave não autorizada, replay)
python3 executar_matriz_ataques.py {hmac|ed25519|mldsa44|falcon512|xmss} --host <IP>

# Rodada de métricas
python3 executar_rodada_metricas.py {hmac|ed25519|mldsa44|falcon512|xmss} --host <IP> --repeticoes 50

# Experimento de acúmulo (intervalo padrão: 3000 ms isolado, 50 ms sequência)
python3 executar_experimento_acumulo.py {hmac|ed25519|mldsa44|falcon512|xmss} {isolado|sequencia} --host <IP>
```

Para repetir o protocolo da Sprint 2, use 50 comandos nas métricas (intervalo
de 1000 ms) e 200 no acúmulo (3000 ms isolado; 50 ms em sequência). Os dados
da Sprint 2 para ML-DSA-44 em sequência têm 150 comandos; mantenha essa
diferença explícita na comparação e não os descreva como 200.

Os resultados vão para `emissor/dados/`. Antes de cada rodada:

- o mecanismo passado ao script deve ser o mesmo gravado na placa;
- reinicie a placa, porque a última sequência aceita fica só na RAM. Como alternativa, use `--sequencia-inicial`.
- antes de coletar XMSS, confira o saldo com `python3 -c "import estado_xmss as e; print(e.status('keys/xmss_privada.bin'))"` dentro de `emissor/`. As rodadas da etapa 5 (50 métricas + 200 isolado + 200 sequência) reservam 450 assinaturas. O consumo das rodadas XMSS é registrado em `dados/xmss_consumo_indices.csv`; o diário `keys/xmss_indices_usados.log` é a fonte para auditar índices perdidos por interrupção abrupta.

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
| `WIFI_SSID`, `WIFI_SENHA` | Rede Wi-Fi. Preencha em `wifi_secrets.h` (fora do git; modelo em [wifi_secrets.h.example](firmware/esp32_autenticador_mqtt/wifi_secrets.h.example)). Sem esse arquivo, os valores ficam vazios. |
| `MQTT_HOST`, `MQTT_PORT` | IP do broker (precisa estar no SAN do certificado; ambiente atual `172.20.10.3`, mantendo `127.0.0.1`, `172.20.10.2` e `10.254.17.153`), também via `wifi_secrets.h`, e porta (8883). |
| `CERTIFICADO_VALIDO_DESDE` | Data mínima, em epoch, que o relógio precisa atingir antes da conexão TLS. |
| `LED_PIN` | GPIO acionado (26). |

**Limites por mecanismo ([limites_mensagem.h](firmware/esp32_autenticador_mqtt/limites_mensagem.h)):**

| `MECANISMO_AUTH` | Tamanho máximo do comando | Buffer MQTT |
|---|---|---|
| HMAC (1) | 128 B | 256 B |
| Ed25519 (2) | 192 B | 320 B |
| ML-DSA-44 (3, padrão) | 4904 B | 5032 B |
| Falcon-512 (4) | 1396 B | 1524 B |
| XMSS (5) | 5064 B | 5192 B |

Falcon-512 usa assinatura PADDED de 666 B. XMSS-SHA2_10_256 usa assinatura
com estado de 2500 B; assine somente por `mecanismos.autenticar()` para
persistir o próximo índice antes de cada assinatura.

**Broker:** porta 8883, TLS 1.2 e `allow_anonymous true`. A autorização é feita pelo MAC ou pela assinatura do comando, não pelo broker.

**Segurança:** as chaves em `emissor/keys/` e `mosquitto/certs/` são apenas de teste. O `.gitignore` já exclui `*.key`, `*.bin` e os arquivos de segredos.

### Estado do XMSS

No XMSS, cada índice (folha da árvore) só pode assinar **uma** mensagem. Quem assina é o emissor; o ESP32 só verifica e não guarda estado. O emissor cuida disso em [emissor/estado_xmss.py](emissor/estado_xmss.py):

- o próximo índice fica dentro de `emissor/keys/xmss_privada.bin` e é gravado no disco (`fsync` + troca atômica) **antes** de cada assinatura. Uma queda pode perder um índice, mas nunca o reutiliza;
- `emissor/keys/xmss_indices_usados.log` registra cada índice reservado. Se a chave for restaurada de uma cópia antiga, a assinatura é **recusada**;
- uma trava de arquivo impede que dois processos do emissor usem o mesmo índice;
- só `mecanismos.autenticar()` assina com essa chave. `carregar_chave_privada()` recusa o XMSS;
- uma chave de altura 10 rende **1023** assinaturas, não 1024: o `xmss-reference` gera assinatura inválida na última folha. Ao esgotar, gere outra com `gerar_chaves_falcon_xmss.py --somente xmss --forcar` e regrave o firmware.

Não copie `xmss_privada.bin` para outra máquina nem a restaure de backup: as proteções acima são locais. O teste `python3 emissor/teste_estado_xmss.py` (chave descartável) cobre reinício, queda, `kill -9`, concorrência, rollback e esgotamento.
