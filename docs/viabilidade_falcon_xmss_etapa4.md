# Falcon-512 / XMSS — Etapa 4: integração ao fluxo MQTT/TLS

> **Status do escopo:** a validação do professor sobre o novo escopo **não
> foi confirmada** até esta data; a integração foi feita a pedido da equipe.
> Nenhum número de desempenho é apresentado aqui (isso é a etapa 5): os
> tempos de verificação aparecem nos logs brutos, mas não foram analisados.

Data: 2026-12-02/03. Decisão que autorizou a integração: [etapa 3](viabilidade_falcon_xmss_etapa3.md).

## O que mudou

### Emissor (`emissor/`)

| Arquivo | Mudança |
|---|---|
| `refs_c/` | Wrappers ctypes + build das referências C (antes em `viabilidade/`). `build_libs_host.sh` gera `refs_c/build/` |
| `mecanismos.py` | Novos `falcon512` (666 B) e `xmss` (2500 B, `com_estado=True`). `carregar_chave_privada` **recusa** o XMSS; `autenticar()` é o único caminho que assina com a chave XMSS da placa |
| `estado_xmss.py` (novo) | Persistência do índice XMSS: trava `flock`, *write-ahead* (grava i+1 com `fsync` + `os.replace` antes de assinar com i), diário de índices por chave, detecção de chave restaurada (rollback), recusa ao esgotar |
| `gerar_chaves_falcon_xmss.py` (novo) | Gera só as chaves Falcon/XMSS; não sobrescreve sem `--forcar`; atualiza `chaves_para_placa.h` e `auth_keys.h` sem tocar nas outras chaves |
| `gerar_auth_keys_firmware.py` | Inclui `FALCON512_CHAVE_PUBLICA`/`XMSS_CHAVE_PUBLICA` quando existem. **Corrige bug pré-existente**: o separador gerava `0x37, ,` (C inválido) |
| `gerar_chaves.py` | **Corrige comportamento pré-existente**: preserva as chaves Falcon/XMSS e gera `auth_keys.h` pelo gerador oficial (antes gravava um `auth_keys.h` só com HMAC) |
| `testar_verificador_mqtt.py`, `executar_rodada_metricas.py`, `matriz_ataques.py` | Assinam via `autenticar()` (resultado idêntico para HMAC/Ed25519/ML-DSA-44; no XMSS persiste o índice). Matriz: chave não autorizada independente para Falcon/XMSS |
| `executar_matriz_ataques.py` | Aceita `falcon512` e `xmss` |
| `autenticacao.py`, `teste_payload_canonico_multimecanismo.py`, `teste_matriz_ataques.py` | Verificação no host dos novos mecanismos; os testes aceitam lista de mecanismos (padrão inalterado) |
| `teste_estado_xmss.py` (novo) | Teste de não reutilização de índice (abaixo) |

### Firmware (`firmware/esp32_autenticador_mqtt/`)

| Arquivo | Mudança |
|---|---|
| `limites_mensagem.h` | `MECANISMO_FALCON512 = 4`, `MECANISMO_XMSS = 5`. Padrão continua `MECANISMO_MLDSA44` |
| `esp32_autenticador_mqtt.ino` | Dois ramos novos em `verificarAutenticador()`; parse, anti-replay, LED, confirmação e métricas **inalterados** e comuns a todos. `wifi_secrets.h` opcional (fora do git) |
| `src/falcon/`, `src/xmss/` | Mesmas fontes (e mesmos patches) dos spikes da etapa 2 |
| `auth_keys.h` | Ganhou os dois arrays novos; os três antigos têm os mesmos bytes |

Build de outro mecanismo sem editar arquivos:
`--build-property "compiler.cpp.extra_flags=-DMECANISMO_AUTH=4" --build-property "compiler.c.extra_flags=-DMECANISMO_AUTH=4"` (5 para XMSS).

## Confirmado

### Persistência do índice XMSS — `teste_estado_xmss.py` (chave descartável)

Todos os cenários passaram; 26 assinaturas emitidas, **nenhum índice repetido**, 26/26 verificam com a chave pública:

| Cenário | Resultado |
|---|---|
| Sequencial (mesmo processo) | índices 0..4 |
| Reinício (processos novos) | continuou em 5, 6, 7 |
| Queda após reservar (`os._exit`) | índice 8 perdido, próxima assinatura usa 9 |
| `kill -9` em momento arbitrário | índice seguinte maior que todos os emitidos |
| 4 processos concorrentes | 12 índices distintos |
| Chave restaurada de cópia antiga | assinatura **recusada** |
| `carregar_chave_privada("xmss")` | recusado |
| Esgotamento | 1022 assina; 1023 recusado |

**Achado:** no último índice (2^h − 1) o `xmss-reference` apaga a chave em
memória *antes* de assinar e devolve uma assinatura inválida (índice
`0xFFFFFFFF`). O teste encontrou isso; `estado_xmss` passou a não usar a
última folha. **Uma chave de altura 10 rende 1023 assinaturas.**

Depois de um desligamento abrupto do PC durante o trabalho, o estado da
chave real estava consistente (próximo índice 3 > maior reservado 2).

### Emissor (chaves reais em `emissor/keys/`)

- `teste_payload_canonico_multimecanismo.py falcon512 xmss`: payload canônico `>IBI` idêntico; legítimo aceito e adulterado rejeitado nos dois.
- `teste_matriz_ataques.py falcon512 xmss`: os 4 cenários com a validade criptográfica esperada; todos os JSON cabem em `TAMANHO_MAX_COMANDO` (Falcon 1368 B máx.; XMSS 5036 B máx. de 5064).
- `gerar_auth_keys_firmware.py` sem chaves novas reproduz o `auth_keys.h` commitado (mesmos bytes; 3 linhas diferem só em espaço final).

### Firmware: compilação (core esp32 3.3.11, `esp32:esp32:esp32`)

- Os 5 mecanismos compilam sem erro e sem avisos nas fontes novas.
- **Sem regressão:** HMAC, Ed25519 e ML-DSA-44 têm tamanho de programa e de RAM estática **idênticos** aos do `HEAD` anterior. Os binários diferem em 67–68 bytes, todos em metadados da imagem (descritor da aplicação com hash do ELF, string de horário de compilação e hash final).

### Ponta a ponta na placa, pelo MQTT/TLS real (2026-12-03)

Mesmo ambiente das coletas da Sprint 2: hotspot do iPhone (PC/broker em
`172.20.10.2`, ESP32 em `172.20.10.6`), container `pqc-mosquitto-tls`
(`eclipse-mosquitto:2`, `mosquitto_tls.conf`), certificado original
(`server.key` recuperado do backup local; a chave pública confere com o
`server.crt` do repositório). Placa recém-reiniciada antes de cada mecanismo.

| Mecanismo | Comando legítimo isolado | Matriz (legítimo / adulterado / chave não autorizada / replay) |
|---|---|---|
| Falcon-512 (`MECANISMO_AUTH=4`) | aceito, LED ligado, confirmação recebida | **4/4**: aceito / autenticacao-invalida / autenticacao-invalida / sequencia-invalida |
| XMSS-SHA2_10_256 (`MECANISMO_AUTH=5`) | aceito, LED ligado, confirmação recebida | **4/4** e, num 2º processo do emissor, **4/4** de novo |

Evidências: `docs/evidencias/e2e_falcon512_serial_20261203_083311.log`,
`docs/evidencias/e2e_xmss_serial_20261203_083549.log`,
`emissor/dados/matriz_resultados_falcon512_real.csv`,
`emissor/dados/matriz_resultados_xmss_real.csv` e
`emissor/dados/matriz_resultados_xmss_real_reinicio.csv`.

**Reinício do emissor (XMSS) no fluxo real:** três processos separados
(teste legítimo, matriz, matriz de novo) consumiram os índices **3, 4, 5, 6, 7**,
consecutivos e sem repetição (diário `emissor/keys/xmss_indices_usados.log`).
Cada processo começou do índice salvo pelo anterior. A chave ficou com o próximo
índice em 8 e 1015 assinaturas restantes.

**Pilha no callback MQTT:** `pilha_pico` (valor bruto de
`uxTaskGetStackHighWaterMark`) ficou em **4864 com Falcon-512**, igual à
Sprint 2, e em **3616 com XMSS**. A estimativa da etapa 3 (folga de ~2 KB)
era pessimista. Não foi preciso aumentar a pilha da loopTask. Esses valores são
só o registro de que a verificação cabe; a comparação entre mecanismos fica
para a etapa 5.

**Etapa 4 concluída para Falcon-512 e XMSS.**

## Pendências e observações para a etapa 5

- ~~`gerar_chaves.py` apagaria os arrays Falcon/XMSS~~ **Corrigido (2026-12-03):** ele preserva `FALCON512_CHAVE_PUBLICA`/`XMSS_CHAVE_PUBLICA` e gera `auth_keys.h` pelo `gerar_auth_keys_firmware.py`. Antes ele gravava um `auth_keys.h` só com HMAC, o que quebrava as outras builds. Testado numa cópia isolada.
- Assinar XMSS no PC leva alguns segundos por assinatura (o núcleo `xmss_core.c` recalcula a árvore). Isso não afeta a verificação no ESP32, mas pesa no pré-assinamento das rodadas de acúmulo.
- Orçamento de índices: 1015 restantes na chave atual. Uma coleta no formato da Sprint 2 usa ~454.
- Ambiente: o `server.key` restaurado em `mosquitto/certs/` recebeu ACL de leitura só para o uid 1883 (usuário do mosquitto no container). Sem isso o broker não sobe ("Permission denied").
