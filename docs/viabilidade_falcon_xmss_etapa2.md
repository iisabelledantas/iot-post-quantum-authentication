# Viabilidade técnica Falcon-512 / XMSS — Etapa 2: teste mínimo isolado

> **Status do escopo:** aguardando validação do professor. Este documento é
> só **viabilidade técnica**. Não traz e não planeja resultados de
> desempenho. Os spikes não medem tempo.

Data: 2026-12-02. Etapa anterior: [viabilidade_falcon_xmss_etapa1.md](viabilidade_falcon_xmss_etapa1.md).

## O que foi feito

> **Nota (2026-12-03, após a etapa 4):** os sketches mínimos (`spike_falcon512`,
> `spike_xmss`), o gerador de vetores e o script `rodar_spike.sh` foram
> **removidos** depois que a integração ao firmware principal foi validada
> ponta a ponta na placa ([etapa 4](viabilidade_falcon_xmss_etapa4.md)).
> Eles nunca chegaram ao histórico do git. Ficaram os logs em
> `docs/evidencias/spike_*.log`. As fontes C e os patches que os spikes usavam
> são **byte a byte os mesmos** que estão hoje em
> `firmware/esp32_autenticador_mqtt/src/` (conferido com `diff -r` antes da
> remoção). Os wrappers ctypes foram para `emissor/refs_c/`.

| Peça | Arquivo (na época) | Onde está hoje |
|---|---|---|
| Fontes de referência (sem alteração) | `terceiros/` | igual (origem e hashes em `terceiros/ORIGEM.md`) |
| Build das bibliotecas no host | `emissor/viabilidade/build_libs_host.sh` | `emissor/refs_c/build_libs_host.sh` |
| Emissor Python via ctypes (mesmo código C do ESP32) | `emissor/viabilidade/refs_ctypes.py` | `emissor/refs_c/refs_ctypes.py` |
| Gerador de vetores + checagem no host | `emissor/viabilidade/gerar_vetores_teste.py` | removido |
| Sketch mínimo Falcon-512 (só verificação) | `firmware/spike_falcon512/` | removido; fontes em `firmware/esp32_autenticador_mqtt/src/falcon/` |
| Sketch mínimo XMSS-SHA2_10_256 (só verificação) | `firmware/spike_xmss/` | removido; fontes em `firmware/esp32_autenticador_mqtt/src/xmss/` |
| Gravar e capturar a serial como evidência | `firmware/rodar_spike.sh` | removido; a captura ficou em `firmware/capturar_serial.py` |

Os quatro casos de teste usam o payload canônico
`struct.pack(">IBI", 1, LIGAR, 1)` = `000000010100000001`, montado por
`protocolo.Comando.empacotar()`:

| Caso | Construção | Esperado |
|---|---|---|
| `valido` | assinado com a chave A, verificado com a pk A | ACEITA |
| `payload_adulterado` | assinatura de A sobre LIGAR, payload trocado para DESLIGAR | REJEITA |
| `assinatura_adulterada` | 1 bit invertido no meio da assinatura | REJEITA |
| `chave_nao_autorizada` | assinado com a chave B, verificado com a pk A | REJEITA |

O replay não entra aqui: ele depende da `sequencia` do protocolo, não da
primitiva, e fica para a etapa 4.

## Confirmado (com evidência)

### Host (PC)

- **Autotestes originais** das duas bibliotecas passaram, incluindo o NIST KAT do Falcon-512/1024 (`terceiros/ORIGEM.md`).
- **Tamanhos reais**, lidos das próprias bibliotecas (saída do gerador de vetores, hoje removido; os mesmos valores são conferidos por `gerar_chaves_falcon_xmss.py` e pelos testes do emissor):
  - Falcon-512: pk **897 B**, sk 1281 B, assinatura padded **666 B**, buffer de verificação 4097 B.
  - XMSS-SHA2_10_256 (OID 0x00000001): pk **4+64 = 68 B**, sk 4+132 B, assinatura **2500 B**, 1024 assinaturas por chave.
- **Os quatro casos** se comportaram como esperado no host, nos dois algoritmos. Falcon retornou `0` / `-4` (`FALCON_ERR_BADSIG`); XMSS retornou `0` / `-1`.
- **Índice XMSS:** a primeira assinatura carrega índice 0 e a chave privada passa a indicar 1, ou seja, `xmss_sign` incrementa o estado como documentado. (A etapa 4 encontrou depois que a última folha, a 1023, gera assinatura inválida na referência: são 1023 assinaturas úteis por chave.)

### ESP32: só compilação (`arduino-cli` 1.5.1, core esp32 **3.3.11**, FQBN `esp32:esp32:esp32`)

- `spike_falcon512` **compila** sem erros e sem avisos no nível padrão.
- `spike_xmss` **compila** sem erros e sem avisos no nível padrão.
- A ocupação estática informada pelo compilador está bem abaixo dos limites da partição padrão (1.310.720 B de flash, 327.680 B de RAM estática). Esses valores são do binário mínimo, **sem Wi-Fi, TLS e MQTT**. Não representam o uso no firmware integrado nem uso em tempo de execução, e por isso não são reportados como resultado.

### ESP32: execução no hardware (2026-12-02, placa em `/dev/ttyUSB0`)

Evidência: `docs/evidencias/spike_falcon512_20261202_232054.log` e
`docs/evidencias/spike_xmss_20261202_232149.log` (commit base `5c7b84f`, core 3.3.11).

| | Falcon-512 | XMSS-SHA2_10_256 |
|---|---|---|
| Rodadas capturadas | 7 | 6 |
| Rodadas com `RESUMO 4/4 casos OK` | **7/7** | **6/6** |
| Retorno: válido / inválidos | `0` / `-4` | `0` / `-1` |
| Panic, reset inesperado, `Stack canary` | nenhum | nenhum |
| `stack_hwm` antes da 1ª verificação → mínimo observado | 6640 → 6432 | 6528 → 3680 |
| `heap_min` | 227816 (estável) | 226896 (estável) |

O `stack_hwm` é o valor bruto de `uxTaskGetStackHighWaterMark(NULL)` na
loopTask (`CONFIG_ARDUINO_LOOP_STACK_SIZE=8192`), o mesmo campo que o
firmware principal grava como `pilha_pico`. Os números valem só para o
**binário mínimo do spike** (sem Wi-Fi, TLS e MQTT), incluem o `printf` do
próprio spike e **não são resultado de desempenho** nem comparáveis com os
dados da Sprint 2.

Na captura, o `arduino-cli monitor` não registra nada fora de um terminal, e
abrir a porta com DTR/RTS ativos segura o ESP32 em reset. Por isso a captura
passou a ser feita por `firmware/capturar_serial.py` (pyserial, com reset
controlado por RTS).

## Observações para a integração (feitas na época; resolvidas na etapa 4)

- **Pilha no XMSS.** A verificação no spike reduziu o `stack_hwm` em cerca
  de 2,85 KB (6528 → 3680); no Falcon a queda foi de cerca de 0,2 KB. A
  estimativa era de folga de ~2 KB no callback MQTT. **Na etapa 4, medido
  no firmware integrado: `pilha_pico` = 3616 (XMSS) e 4864 (Falcon)**, e não
  foi preciso aumentar a pilha.
- **Assinatura anexada.** O `xmss_sign_open` da referência exige dois
  buffers de 2509 B (`sig‖msg` e saída). No firmware integrado eles ficaram
  estáticos, como no spike.

## Critérios usados nesta etapa

**Aprovação:** todas as rodadas com `RESUMO 4/4 casos OK`, sem reset, panic
ou `Stack canary`. **Corte:** se travasse, reiniciasse ou estourasse a
memória, o log seria registrado e o algoritmo **não** seria integrado. Os dois
algoritmos foram aprovados (tabela acima).
