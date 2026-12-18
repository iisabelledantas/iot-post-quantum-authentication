# Autenticação de comandos MQTT no ESP32: HMAC-SHA-256 × Ed25519 × ML-DSA-44 × Falcon-512 × XMSS

Bancada experimental que compara mecanismos de autenticação de comandos em um ESP32 que recebe comandos via MQTT sobre TLS. Os dados vêm de uma única sessão padronizada (`recoleta_20261210`) e estão em [emissor/dados/recoleta_20261210/](emissor/dados/recoleta_20261210/).

## 1. Visão geral

O TLS protege o canal até o broker, mas o broker aceita clientes anônimos e encaminha qualquer publicação. Aqui, cada comando leva um MAC ou uma assinatura sobre uma mensagem canônica de 9 bytes, e o ESP32 só o executa se o autenticador for válido e a sequência for maior que a última aceita (anti-replay).

| Mecanismo | Tipo | Autenticador | Chave na placa | Implementação no ESP32 |
|---|---|---|---|---|
| HMAC-SHA-256 | Simétrico | 32 B | Segredo de 32 B | PSA Crypto (ESP-IDF) |
| Ed25519 | Assinatura clássica | 64 B | Pública, 32 B | Monocypher |
| ML-DSA-44 | Assinatura pós-quântica | 2420 B | Pública, 1312 B | biblioteca Arduino `mldsa` 0.3.0 |
| Falcon-512 | Assinatura pós-quântica (formato *padded*) | 666 B | Pública, 897 B | referência `Falcon-impl-20211101` |
| XMSS-SHA2_10_256 | Assinatura baseada em hash, **com estado** | 2500 B | Pública, 68 B (64 + 4 de OID) | `xmss-reference` `171ccbd` |

Métricas:
- **No ESP32:** tempo de cada etapa da autenticação (parsing, decodificação, canonização, preparação, operação criptográfica, liberação), processamento até a confirmação, heap mínimo, margem de pilha e tamanho da mensagem.
- **No emissor:** latência de confirmação (mediana e p95), mensagens sem resposta e intervalos reais de publicação.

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

## 4. Pré-requisitos

- Linux, com Python 3.12 (validado) e `gcc` mais `libssl-dev` para compilar as referências C do emissor.
- Docker (ou Mosquitto nativo).
- `arduino-cli` (validado com 1.5.1) com o core `esp32:esp32` **3.3.11** e as bibliotecas `PubSubClient` 2.8 e `mldsa` 0.3.0.
- ESP32 com LED no GPIO 26, Wi-Fi de 2,4 GHz com acesso a NTP (o relógio é necessário para validar o certificado).

```bash
python3 -m venv emissor/.venv
emissor/.venv/bin/pip install -r emissor/requirements.txt
bash emissor/refs_c/build_libs_host.sh
```

## 5. Execução

**Broker:**

```bash
docker run -d --name pqc-mosquitto-tls -p 8883:8883 -v "$PWD/mosquitto:/mosquitto/config" \
  eclipse-mosquitto:2 mosquitto -c /mosquitto/config/mosquitto_tls.conf
```

Na sessão do artigo, a imagem `eclipse-mosquitto:2` correspondia ao Mosquitto 2.1.4.

Dentro do container, o mosquitto roda como uid 1883 e precisa ler `mosquitto/certs/server.key`: `setfacl -m u:1883:r mosquitto/certs/server.key`. O certificado de teste vale para `localhost`, `127.0.0.1` e `172.20.10.2`–`.14`; em outra rede, gere novos certificados e o `tls_ca.h` correspondente.

**Chaves:** as chaves privadas não estão no repositório. Para uma sessão nova:

```bash
cd emissor && python3 gerar_chaves.py --forcar && python3 gerar_chaves_falcon_xmss.py --forcar
```

**Firmware:** copie `wifi_secrets.h.example` para `wifi_secrets.h`, preencha a rede e o IP do broker, e compile:

```bash
ferramentas/compilar_firmware.sh 0 hmac ed25519 mldsa44 falcon512 xmss   # 0 = WIFI_PS_NONE
```

**Coleta:** com o broker no ar e a placa na porta serial (padrão `/dev/ttyUSB0`), ajuste `HOST`, `SESSAO` e `REDE` (variáveis de ambiente lidas por [ferramentas/sessao.sh](ferramentas/sessao.sh)) e execute:

```bash
ferramentas/diagnostico_wifi.sh                                    # opcional; requer os builds PS=1 e PS=0 do HMAC
ferramentas/coleta_principal.sh hmac ed25519 mldsa44 falcon512 xmss
python3 ferramentas/analisar_coleta.py emissor/dados/<sessao>      # tabelas do artigo
```

**Coleta sequencial complementar (firmware instrumentado `recebimento-v1`).** Esta coleta responde ao feedback de que a fila nas rodadas sequenciais era só uma hipótese. Ela repete apenas a latência sequencial, com 3 rodadas por mecanismo de 200 comandos a cada 50 ms e cauda de 60 s, e usa chaves novas geradas em 2026-12-17. O firmware passa a medir, por comando:
- o recebimento (`mqtt.loop()` até o callback: leitura TLS, decifragem e parsing MQTT);
- o print `[metricas]` no serial;
- o publish das métricas;
- o início e o fim de cada callback no relógio do ESP32.

```bash
ferramentas/coleta_sequencial_instrumentada.sh hmac ed25519 mldsa44 falcon512 xmss   # ~45 min
python3 ferramentas/analisar_sequencial_instrumentado.py emissor/dados/<sessao>/sequencial
```

A análise decompõe o serviço de cada comando no ESP32 e estima a espera em fila. Ela também compara essa espera com a recorrência de Lindley alimentada pelo serviço medido no ESP32 e pelos intervalos reais do emissor. As definições estão na docstring do script.


**Testes offline** (sem placa nem broker, a partir de `emissor/`): `teste_estado_xmss.py` (usa uma chave XMSS descartável), `teste_matriz_ataques.py`, `teste_payload_canonico_multimecanismo.py` e `teste_recoleta_simulada.py`. Os dois do meio precisam das chaves em `keys/`. Eles só testam o XMSS se ele for pedido explicitamente, porque isso consome índices da chave real.

## 6. Protocolo da mensagem

1. Mensagem canônica: `struct.pack(">IBI", device_id=1, operacao, sequencia)`, com operação `1` = ligar e `0` = desligar.
2. Publicação em `comandos/esp32-teste`: `{"acao":"ligar","seq":1,"mac":"<autenticador em hex>"}`.
3. O ESP32 valida o JSON (`formato-invalido`), depois o autenticador (`autenticacao-invalida`) e, por fim, a sequência (`sequencia-invalida` se `seq` ≤ última aceita). O contador fica na RAM e reinicia com a placa.
4. Confirmação em `status/esp32-teste`: `{"resultado":"aceito","detalhe":"ligar","seq":1}`. Depois, as métricas vão para `metricas/esp32-teste`.

Limites por mecanismo ([limites_mensagem.h](firmware/esp32_autenticador_mqtt/limites_mensagem.h)):

| `MECANISMO_AUTH` | Tamanho máximo do comando | Buffer MQTT |
|---|---|---|
| HMAC (1) | 128 B | 640 B |
| Ed25519 (2) | 192 B | 640 B |
| ML-DSA-44 (3, padrão) | 4904 B | 5032 B |
| Falcon-512 (4) | 1396 B | 1524 B |
| XMSS (5) | 5064 B | 5192 B |

## 7. Estado do XMSS

No XMSS, cada índice (folha da árvore) só pode assinar **uma** mensagem. Quem assina é o emissor, e o ESP32 só verifica ([emissor/estado_xmss.py](emissor/estado_xmss.py)):

- O próximo índice fica dentro de `emissor/keys/xmss_privada.bin` e é gravado no disco (`fsync` + troca atômica) **antes** de cada assinatura. Uma queda pode perder um índice, mas nunca o reutiliza.
- `emissor/keys/xmss_indices_usados.log` registra cada índice reservado. Se a chave for restaurada de uma cópia antiga, a assinatura é recusada.
- Uma trava de arquivo impede que dois processos usem o mesmo índice. Só `mecanismos.autenticar()` assina com essa chave.
- Uma chave de altura 10 rende **1023** assinaturas: o `xmss-reference` gera uma assinatura inválida na última folha. A sessão do artigo consumiu 454 índices da chave `11a74613901dda46`, já substituída; a coleta complementar usa a chave `e814303a024900d3`. O consumo por rodada fica em `emissor/dados/xmss_consumo_indices.csv`.

Não copie `xmss_privada.bin` para outra máquina nem a restaure de backup.

## 8. Segurança

Todas as chaves e certificados são **de teste**. O segredo HMAC e as chaves públicas estão em `auth_keys.h` e `chaves_para_placa.h` (no git), para permitir compilar o firmware. O `.gitignore` exclui as chaves privadas (`*.bin`, `*.key`), o `wifi_secrets.h` e os builds.
