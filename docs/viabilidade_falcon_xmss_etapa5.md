# Falcon-512 / XMSS — Etapa 5: coleta comparável

> **Status do escopo:** validação do novo escopo pelo professor confirmada,
> conforme informação da equipe em 2026-12-04. Este documento registra
> viabilidade técnica e coleta experimental; não representa, por si só, uma
> conclusão sobre segurança ou desempenho dos mecanismos.

**Execução em 2026-12-03 (horário local):** a etapa 5 foi executada no ESP32
real, com Arduino ESP32 core 3.3.11, FQBN `esp32:esp32:esp32`, COM3 e broker
TLS `eclipse-mosquitto:2` em `172.20.10.3:8883`. A rede mudou em relação à
Sprint 2 (`172.20.10.2`); os certificados locais foram reemitidos após a
autorização da equipe transmitida pelo usuário, e cadeia/IP foram verificados.
O trust anchor correspondente foi atualizado no firmware. `wifi_secrets.h`
contém credenciais locais e permanece ignorado pelo Git. Falcon e XMSS foram
compilados e gravados; as três rodadas comparáveis de cada um foram coletadas.
Os CSVs e as evidências seriais disponíveis estão listados abaixo.

## Confirmado

- Etapas 1–4 concluíram a compilação e o fluxo MQTT/TLS nos cinco mecanismos.
  Falcon-512 usa `MECANISMO_AUTH=4`, assinatura PADDED de 666 B; XMSS-SHA2_10_256
  usa `MECANISMO_AUTH=5`, assinatura de 2500 B e estado persistente no emissor.
- A matriz de ataques da etapa 4 passou 4/4 nos dois mecanismos no ESP32 real.
- `pilha_pico` na integração MQTT foi registrado como 4864 (Falcon) e 3616
  (XMSS). Esses valores são evidência de que a verificação coube; não entram
  como resultados de desempenho desta etapa.
- Os scripts de métricas e acúmulo agora aceitam `falcon512` e `xmss`. Ambos
  montam o payload canônico pelo fluxo existente e assinam por
  `mecanismos.autenticar()`. No XMSS, isso usa write-ahead e o diário de índices.
- Para preservar a cadência de 1000 ms na coleta de métricas XMSS, os 50
  payloads foram pré-assinados por `mecanismos.autenticar()` antes dos envios.
  O caminho de HMAC, Ed25519 e ML-DSA-44 permanece inalterado.
- No acúmulo, todas as assinaturas são pré-geradas antes do calendário de
  publicação. O CSV auxiliar `emissor/dados/xmss_consumo_indices.csv` registra
  índice inicial, índice final exclusivo e assinaturas reservadas em cada
  coleta XMSS concluída ou interrompida de forma tratável. Para interrupção
  abrupta, o diário `emissor/keys/xmss_indices_usados.log` continua sendo a
  fonte autoritativa dos índices reservados.
- A configuração local do Wi-Fi está preenchida e ignorada pelo Git. O usuário
  confirmou alinhamento com a equipe para o certificado de teste local. O
  certificado atual tem SANs `localhost`, `127.0.0.1`, `172.20.10.2`,
  `10.254.17.153` e `172.20.10.3`; a cadeia foi verificada. O trust anchor
  correspondente e o novo host MQTT foram gravados na placa para esta coleta.
- O container `pqc-mosquitto-tls` está ativo, usando `eclipse-mosquitto:2`, e
  expõe a porta TLS 8883. O log do broker confirmou inicialização sem o erro
  anterior de correspondência certificado/chave.
- As bibliotecas de referência do host (`libfalcon_host.so` e
  `libxmss_host.so`) foram compiladas em container Linux local. Esse artefato
  de build não substitui as chaves privadas necessárias para assinar.

## Protocolo confirmado nos CSVs Sprint 2

| Experimento | Repetições | Intervalo | Rodadas registradas |
|---|---:|---:|---|
| Métricas | 50 por mecanismo | 1000 ms (padrão do script) | 1 por mecanismo |
| Acúmulo isolado | 200 | 3000 ms | 1 por mecanismo |
| Acúmulo sequência HMAC | 200 | 50 ms | 2: uma rodada sem resposta e uma rodada concluída |
| Acúmulo sequência Ed25519 | 200 | 50 ms | 1 |
| Acúmulo sequência ML-DSA-44 | 150 | 50 ms | 1 |

Os scripts foram preparados para 50 comandos de métricas e 200 por cenário de
acúmulo, que correspondem às rodadas concluídas de HMAC/Ed25519. O registro
ML-DSA-44 em sequência tem 150 comandos; essa diferença deve permanecer
explícita na comparação. Não se propõe recoletar nenhum mecanismo antigo.

O ambiente documentado na etapa 4 foi hotspot do iPhone, broker em
`172.20.10.2`, container `eclipse-mosquitto:2`, configuração
`mosquitto/mosquitto_tls.conf`, porta TLS 8883. Na tentativa atual, o usuário
mudou para uma rede cujo IP Wi-Fi do computador é `172.20.10.3`. Essa diferença
deve constar nas observações dos CSVs e logs. O certificado de teste local foi
reemitido após alinhamento confirmado pelo usuário com a equipe.

## Referência Sprint 2 — métricas já coletadas

Medianas calculadas a partir dos CSVs originais de 50 comandos. O p95 usa o
mesmo cálculo do script (`statistics.quantiles`, 100 quantis). `tamanho_msg` é
o JSON publicado, não apenas a assinatura. Heap e pilha são os campos do
firmware; para `heap_min` e `pilha_pico`, a tabela mostra o menor valor
registrado entre as linhas de cada arquivo.

| Mecanismo | Verificação mediana (µs) | Heap mínimo observado (B) | Pico de pilha observado (B) | Mensagem mediana (B) | Latência mediana (ms) | Latência p95 (ms) | Perdas |
|---|---:|---:|---:|---:|---:|---:|---:|
| HMAC-SHA-256 | 733 | 126440 | 4876 | 99 | 164.895 | 860.168 | 0/50 |
| Ed25519 | 23870.5 | 127684 | 4864 | 163 | 175.628 | 436.778 | 0/50 |
| ML-DSA-44 | 14870 | 116020 | 4864 | 4875 | 192.727 | 423.320 | 0/50 |
| Falcon-512 | 4999.5 | 121744 | 4864 | 1367 | 133.156 | 1544.065 | 0/50 |
| XMSS-SHA2_10_256 | 102770.5 | 107232 | 3616 | 5035 | 231.539 | 305.388 | 0/50 |

Os CSVs de referência são `metricas_hmac_1795788872.csv`,
`metricas_ed25519_1795789064.csv` e `metricas_mldsa44_1795789240.csv`, além de
`metricas_agregadas.csv`. HMAC permanece um mecanismo válido no modelo de
emissor confiável com chave pré-provisionada. Extração física da chave é apenas
uma hipótese de modelo de ameaça, não um teste realizado.

As métricas Falcon/XMSS vêm de `metricas_falcon512_etapa5.csv` e
`metricas_xmss_etapa5.csv`; foram 50 comandos legítimos por mecanismo. O tamanho
é o JSON MQTT mediano (inclui a assinatura hexadecimal e os campos do
protocolo), não o tamanho binário da assinatura: Falcon tem assinatura PADDED
de 666 B e XMSS de 2500 B. Heap é o menor `heap_min` registrado. Pico de pilha
usa o menor high-water mark livre observado (`pilha_pico`), o valor mais
conservador entre as amostras.

## Acúmulo de mensagens

| Mecanismo | Cenário | N | Intervalo | Mediana (ms) | p95 (ms) | Sem resposta |
|---|---|---:|---:|---:|---:|---:|
| HMAC-SHA-256 | isolado | 200 | 3000 ms | 114.387 | 324.282 | 0/200 |
| HMAC-SHA-256 | sequência concluída | 200 | 50 ms | 41.218 | 250.949 | 0/200 |
| Ed25519 | isolado | 200 | 3000 ms | 107.686 | 320.600 | 0/200 |
| Ed25519 | sequência | 200 | 50 ms | 108.828 | 349.273 | 0/200 |
| ML-DSA-44 | isolado | 200 | 3000 ms | 129.764 | 295.735 | 0/200 |
| ML-DSA-44 | sequência | 150 | 50 ms | 958.650 | 1846.178 | 0/150 |
| Falcon-512 | isolado | 200 | 3000 ms | 109.523 | 161.591 | 0/200 |
| Falcon-512 | sequência | 200 | 50 ms | 55.501 | 453.913 | 0/200 |
| XMSS-SHA2_10_256 | isolado | 200 | 3000 ms | 243.160 | 434.628 | 0/200 |
| XMSS-SHA2_10_256 | sequência corrigida (cauda 60 s) | 200 | 50 ms | 10576.544 | 19998.526 | 0/200 |

Na sequência, a mediana do primeiro/último terço foi 52.917/151.606 ms para
Falcon e 3695.275/17583.778 ms para a sequência XMSS corrigida. Mediana e p95
usam as latências recebidas; perdas estão na coluna própria. Para o artigo, use
a sequência XMSS corrigida com cauda de 60 s, chave fingerprint
`3fb03eb917a3cc6b`, índices `[0,200)` e 200/200 confirmações. As coletas XMSS
de métricas e cenário isolado da tabela permanecem as rodadas principais da
chave `3e7e8d99476be417`; portanto, os três cenários XMSS não usam a mesma
geração de chave e isso deve ser considerado ao descrever o protocolo. A
tentativa preliminar de sequência com 72 confirmações ausentes continua
preservada nos CSVs para auditoria, mas não é o resultado de sequência a usar
na comparação principal. As novas rodadas por comando estão em
`acumulo_falcon512_isolado_1796350333.csv`,
`acumulo_falcon512_sequencia_1796349649.csv`,
`acumulo_xmss_isolado_1796352174.csv` e
`acumulo_xmss_sequencia_1796351186.csv`; os agregados também foram anexados a
`acumulo_resultados_agregados.csv`. A sequência HMAC inicial da Sprint 2 teve 200/200 sem
resposta e a rodada concluída subsequente é a apresentada na tabela. A diferença
de 150 amostras de ML-DSA-44 também permanece explícita. Rodadas distintas não
foram combinadas nem os CSVs originais substituídos.

## Índices XMSS e evidências seriais

As coletas XMSS principais reservaram 450 índices: métricas `[0,50)`, sequência
`[50,250)` e isolado `[250,450)`. Em 2026-12-04, uma repetição de métricas
reservou `[450,500)`, mas foi interrompida após uma troca de Wi-Fi e não gerou
CSV de resultado. Esse lote não entra nas tabelas. Depois que o PC voltou à rede
do ESP32, foram concluídas repetições suplementares: métricas `[500,550)`,
sequência `[550,750)` e isolado `[750,950)`. O estado final conferido foi
`proximo_indice=950` de 1024, restando 73 assinaturas válidas. Todas as reservas
passaram por `mecanismos.autenticar()` e estão registradas em
`emissor/dados/xmss_consumo_indices.csv` e no diário protegido da chave. Nos
cenários de acúmulo, as assinaturas foram preparadas antes do calendário de
envio. Os resultados principais e suplementares acima pertencem à chave usada
nessas coletas, fingerprint `3e7e8d99476be417`, cujo índice final foi 950.

Para corrigir a observação de confirmações da sequência, uma nova chave XMSS foi
gerada em 2026-12-04: fingerprint `3fb03eb917a3cc6b`. A chave pública do
emissor foi sincronizada com `firmware/esp32_autenticador_mqtt/auth_keys.h` e
conferida byte a byte; a compilação XMSS com core 3.3.11 passou
(`docs/evidencias/xmss_nova_chave_compile_20261204.log`). A placa foi gravada
com essa chave pública e a coleta corretiva concluiu 200 assinaturas por
`mecanismos.autenticar()`, índices `[0,200)`. O saldo atual conferido é índice
200, restando 823 assinaturas válidas. Não gere outra chave.

### Repetições suplementares na rede compartilhada (2026-12-04)

O PC estava em `172.20.10.3`, o ESP32 em `172.20.10.8`, ambos na mesma rede; o
broker TLS respondeu em `172.20.10.3:8883` e o certificado validou esse IP. O
firmware foi gravado com `MECANISMO_AUTH=5`, FQBN `esp32:esp32:esp32` e core
ESP32 3.3.11. As repetições preservam o protocolo da etapa 5 e são apresentadas
separadamente; não substituem nem são combinadas com as coletas principais.

| Coleta XMSS suplementar | Parâmetros | Enviados | Confirmações observadas pelo emissor | Mediana de latência | p95 |
|---|---|---:|---:|---:|---:|
| Métricas | 50; intervalo 1000 ms | 50 | 50/50 | 242,526 ms | 345,192 ms |
| Acúmulo — sequência | 200; intervalo 50 ms | 200 | 119/200; 81 sem resposta (40,5%) | 7.744,569 ms | 13.514,112 ms |
| Acúmulo — sequência, cauda 60 s | 200; intervalo 50 ms | 200 | 200/200 | 10.576,544 ms | 19.998,526 ms |
| Acúmulo — isolado | 200; intervalo 3000 ms | 200 | 200/200 | 253,858 ms | 578,728 ms |

Na coleta de métricas, a mediana de verificação foi 105.206 µs, o menor heap
mínimo observado foi 104.500 B, o menor `pilha_pico` foi 3616 B e a mediana do
tamanho da mensagem foi 5035 B. Os logs seriais suplementares registram,
respectivamente, 50, 200 e 200 eventos de métricas. Na sequência, portanto, as
81 ausências são confirmações não observadas pelo emissor; não são tratadas
como evidência de rejeição pelo ESP32. Elas formam o sufixo de sequências
120–200; a sequência 119 ainda teve confirmação, com latência de 14.045,6 ms.
O emissor encerrou a observação 10 s após o último envio (duração total medida
de 20,009 s), e o serial registrou os 200 eventos de métricas sem mensagens de
falha ao publicar o status. Isso torna provável que a janela de cauda tenha
encerrado antes de todas as confirmações atrasadas chegarem. Como o MQTT usa
QoS 0, não é possível provar retrospectivamente que esse foi o único motivo.
Na repetição corretiva, com a janela ampliada para 60 s, o emissor observou
200/200 confirmações; a mediana foi 10.576,544 ms e o p95 19.998,526 ms. O
resultado sustenta a hipótese de respostas atrasadas além da janela original,
sem provar que nenhuma perda QoS 0 também ocorreu na primeira execução. As duas
rodadas permanecem separadas e preservadas.

CSVs suplementares: `metricas_xmss_repeticao_rede_atual.csv`,
`acumulo_xmss_sequencia_1796388961.csv`,
`acumulo_xmss_isolado_1796389991.csv` e
`acumulo_xmss_sequencia_1796393689.csv`. Logs seriais: `xmss_repeticao_boot_20261204.log`,
`xmss_repeticao_sequencia_20261204.log` e
`xmss_repeticao_isolado_20261204.log` e
`xmss_repeticao_sequencia_cauda60_20261204_recorte.log`.

Logs Falcon: `falcon512_metricas.log`, `falcon512_sequencia.log` e
`falcon512_isolado.log`. Logs XMSS: `xmss_metricas.log`,
`xmss_metricas_coleta.log`, `xmss_sequencia.log` e
`xmss_isolado_boot_recovery.log`. Limitação: a captura serial
`xmss_metricas_coleta.log` foi interrompida após 37 eventos de métrica; a de
sequência contém 195 eventos de métrica para 200 publicações; a captura iniciada
ao final do cenário isolado ficou vazia, e `xmss_isolado_boot_recovery.log`
registra apenas boot. Os logs suplementares registram 50/200/200 eventos nas
três primeiras rodadas e 200 eventos na coleta corretiva; os CSVs originais e
suas ausências permanecem preservados.

## Build observado nesta execução

| Mecanismo gravado | Flash do programa | RAM estática reportada pelo compilador |
|---|---:|---:|
| Falcon-512 | 1,037,121 B (79%) | 54,772 B (16%) |
| XMSS-SHA2_10_256 | 1,032,745 B (78%) | 61,196 B (18%) |

Os percentuais são os exibidos pelo Arduino CLI para o ESP32 selecionado; não
são medidas de heap em execução. As medidas em execução permanecem na tabela
comparativa acima.

## Protocolo executado

Cada rodada começou com reset da placa, mecanismo correspondente gravado e
emissor conectado ao broker TLS em `172.20.10.3:8883`. Foram mantidos o payload
canônico `struct.pack(">IBI", device_id, operacao, sequencia)`, a rejeição de
comandos inválidos e os pontos de medição do firmware (`esp_get_minimum_free_heap_size()`,
`uxTaskGetStackHighWaterMark(NULL)`, tempo de verificação e tamanho da mensagem).
A latência foi medida no emissor, do publish à confirmação correspondente.

Para cada mecanismo novo foram executados 50 comandos de métricas a 1000 ms,
200 comandos isolados a 3000 ms e 200 comandos em sequência a 50 ms. Os CSVs de
Sprint 2 foram preservados como referência; não foram recoletados. A rede desta
execução é diferente da Sprint 2: o IP do host/broker foi `172.20.10.3` em vez
de `172.20.10.2`, portanto diferenças de rede podem influenciar latência e
perdas. Os certificados locais e o trust anchor do firmware foram atualizados
após a autorização de regeneração transmitida pela equipe via usuário.

Antes de assinar, o saldo XMSS foi conferido em índice 0 de 1024. As 50
assinaturas da rodada de métricas foram pré-geradas; nos dois cenários de
acúmulo, todos os payloads foram pré-assinados antes do calendário de publish.
Isso evita que o tempo de assinatura no emissor distorça a cadência. Na chave
`3e7e8d99476be417`, as 450 assinaturas da coleta principal, 50 de uma tentativa
interrompida e 450 das repetições suplementares foram reservadas via
`mecanismos.autenticar()`, terminando no índice 950. Na chave corretiva
`3fb03eb917a3cc6b`, a sequência com cauda ampliada reservou `[0,200)` e o estado
atual ficou no índice 200. Índices reservados em falhas/cancelamentos não são
reutilizados.

As rodadas foram registradas em CSVs sob `emissor/dados/`; as capturas seriais
disponíveis ficam em `docs/evidencias/`. Logs incompletos e ausentes estão
identificados na seção de evidências, sem reconstrução ou preenchimento de
telemetria não capturada.

## Pendente / limitações

- A captura serial das coletas principais XMSS continua incompleta, embora as
  repetições suplementares tenham logs completos por evento. Os CSVs principais
  permanecem intactos, incluindo as 72 confirmações ausentes na sequência; a
  primeira repetição suplementar de sequência registrou 81 ausências no
  emissor; a repetição corretiva com cauda de 60 s recebeu 200/200 confirmações.
- A conectividade das repetições suplementares foi validada: PC `172.20.10.3`,
  ESP32 `172.20.10.8` e broker TLS acessível no mesmo ambiente. A rede usada
  depois pode mudar sem alterar esses registros experimentais.
- A comparação Sprint 2 versus etapa 5 usa redes/IPs diferentes
  (`172.20.10.2` e `172.20.10.3`), o que limita atribuir diferenças de latência
  apenas ao mecanismo criptográfico.
- ML-DSA-44 em sequência tem 150 amostras históricas, enquanto as demais
  sequências completas têm 200; houve também uma primeira tentativa HMAC sem
  respostas, preservada no agregado original.
- A matriz de ataques 4/4 da etapa 4 não foi repetida após a geração das chaves
  locais desta máquina. A coleta legítima confirma a operação do par atual,
  mas não revalida a matriz de ataques com esse par.
- Não foi realizado teste de extração física da chave HMAC; isso permanece
  apenas uma hipótese de modelo de ameaça. HMAC não é tratado como inseguro.

As chaves privadas, `wifi_secrets.h`, arquivos XMSS de estado e demais segredos
continuam ignorados pelo Git. Nenhum segredo foi adicionado ao Git.
