# Roteiro de recoleta — Isabelle (feedbacks das entregas 2 e 3)

**Antes da coleta definitiva:** validar os cinco builds, a telemetria e o diagnóstico de Wi-Fi. Este roteiro substitui a versão anterior. Usar a branch `feature/correcoes-feedback-final` após Larissa subir o complemento. A coleta continua com JSON hexadecimal, os cinco mecanismos, a mesma placa e as mesmas chaves autorizadas. Não executar geradores de chaves, não copiar/restaurar chaves XMSS nem utilizar material do ZIP. Os testes simulados não verificam a criptografia ou a placa.

## 1. Preparação

Na raiz do repositório, conferir a situação local antes de trocar de branch (preservar evidências, arquivos ignorados e o estado XMSS):

```bash
git status
git fetch origin
git switch feature/correcoes-feedback-final
git pull --ff-only origin feature/correcoes-feedback-final
git rev-parse HEAD
```

Se a branch ainda não existir localmente, usar `git switch --track origin/feature/correcoes-feedback-final`. Se houver conflito ou alteração local em arquivo rastreado, parar e resolver com a equipe, sem `reset --hard`, `clean` ou restauração de chaves. Não reaplicar os patches depois de obter o commit pelo Git.

Usar o ambiente Linux original que mantém o estado autoritativo do emissor XMSS (pode ser WSL/container se esse já for o ambiente original; não migrar o estado). `estado_xmss` usa `fcntl` e as referências C usam `.so`. Para a compilação/gravação do ESP32, pode-se continuar usando a instalação Windows do Arduino CLI que já funcionou com COM3.

No ambiente do emissor, a partir da raiz:

```bash
python3 -m pip install -r emissor/requirements.txt
python3 emissor/teste_recoleta_simulada.py
```

Na máquina de compilação, registrar as saídas:

```text
arduino-cli core list
arduino-cli lib list
arduino-cli board list
```

Manter core 3.3.11 e versões já validadas; registrar as versões reais, sem atualizar arbitrariamente. Se necessário, compilar somente as referências C com `bash emissor/refs_c/build_libs_host.sh` no ambiente Linux do emissor. Não executar scripts de geração de chaves. Conferir as chaves públicas autorizadas contra o firmware e usar apenas as chaves existentes. Para HMAC, usar rótulo administrativo da chave, nunca o segredo. Manter a mesma instância do broker TLS 8883, mesmo certificado e host correspondente ao SAN, mesma rede, placa e alimentação. Registrar configuração do broker, TLS, MQTT, versões e condições. Evitar outros emissores/publicações durante os testes.

## 2. Compilação e gravação

Seletores de mecanismo: `1=hmac`, `2=ed25519`, `3=mldsa44`, `4=falcon512`, `5=xmss`. Seletor de Wi-Fi: `WIFI_PS_EXPERIMENTO=1` ativa `WIFI_PS_MIN_MODEM`; `0` desativa modem-sleep (`WIFI_PS_NONE`). O firmware confirma o modo após conexão/reconexão e não inicia MQTT se não conseguir configurá-lo. Não alterar bibliotecas criptográficas para esse diagnóstico.

O procedimento usa uma única revisão de código com compilações específicas por mecanismo, não um único binário. **Confirmar com o professor se isso satisfaz “mesmo firmware” antes da coleta principal.** Os diagnósticos podem ser feitos enquanto essa confirmação estiver pendente.

### Windows (PowerShell, na raiz)

```powershell
$Porta = 'COM3'  # confirmar com board list
$N = 1          # mecanismo
$ModoWifi = 1   # 1=min_modem; 0=none
$Flags = "-DMECANISMO_AUTH=$N -DWIFI_PS_EXPERIMENTO=$ModoWifi"
$Build = Join-Path $env:TEMP "iot-recoleta-$N-$ModoWifi"
arduino-cli compile --fqbn esp32:esp32:esp32 --build-property "compiler.cpp.extra_flags=$Flags" --build-property "compiler.c.extra_flags=$Flags" --output-dir "$Build" firmware/esp32_autenticador_mqtt
if ($LASTEXITCODE -ne 0) { throw 'Falha na compilacao; nao gravar' }
arduino-cli upload -p $Porta --fqbn esp32:esp32:esp32 --input-dir "$Build" firmware/esp32_autenticador_mqtt
```

### Linux (Bash, alternativa se o Arduino CLI e a porta estiverem disponíveis)

```bash
PORTA=/dev/ttyUSB0
N=1
PS=1
FLAGS="-DMECANISMO_AUTH=$N -DWIFI_PS_EXPERIMENTO=$PS"
BUILD="/tmp/iot-recoleta-$N-$PS"
arduino-cli compile --fqbn esp32:esp32:esp32 \
  --build-property "compiler.cpp.extra_flags=$FLAGS" \
  --build-property "compiler.c.extra_flags=$FLAGS" \
  --output-dir "$BUILD" firmware/esp32_autenticador_mqtt && \
arduino-cli upload -p "$PORTA" --fqbn esp32:esp32:esp32 --input-dir "$BUILD" firmware/esp32_autenticador_mqtt
```

Antes de iniciar qualquer rodada, observar o serial a 115200 baud e esperar a conexão MQTT. Registrar as linhas `[experimento] mecanismo=... idf=...`, `[experimento] sha_hw_config=...` e `[experimento] wifi_ps=...`. Se o mecanismo/modo não coincidir com o planejado, se houver erro de configuração, desconexão ou falha de inscrição, não iniciar. Guardar logs sem expor credenciais. Reiniciar a placa antes de cada rodada para zerar o contador anti-replay e os mínimos de memória; aguardar reconexão. **Nunca reiniciar/restaurar o estado persistente de assinatura XMSS.** O monitor serial deve estar fechado durante upload se ocupar a porta.

## 3. Diagnóstico HMAC do Wi-Fi (antes da coleta principal)

O feedback da Entrega 2 pede investigar se a economia de energia explica a latência menor no cenário sequencial. Fazer quatro rodadas de 50 publicações HMAC, sem alterar chaves, JSON ou algoritmos. Não misturar com as rodadas de 200 comandos. A configuração SHA é registrada, não alterada. O resultado desse teste não prova por si só a causa dos dados históricos.

| Rodada | Build | Cenário | Intervalo | Publicações |
|---|---|---|---:|---:|
| A | HMAC, `PS=1` | isolado | 3000 ms | 50 |
| B | HMAC, `PS=1` | sequencia | 50 ms | 50 |
| C | HMAC, `PS=0` | isolado | 3000 ms | 50 |
| D | HMAC, `PS=0` | sequencia | 50 ms | 50 |

No Bash do emissor, na pasta `emissor`, preencher os valores reais. Os valores em maiúsculas abaixo são exemplos/identificadores a substituir, não credenciais. O identificador de sessão deve ser novo e igual nos cinco mecanismos; escolher um nome seguro para pasta (letras, números, `_`, `-`).

```bash
HOST=IP_REAL_DO_BROKER
SESSAO=ID_NOVO_DA_SESSAO
REDE=ID_NAO_SECRETO_DA_REDE
CORE=3.3.11
LIBS='PubSubClient=VERSAO_REAL;mldsa=VERSAO_REAL;refs=REVISAO_REAL'
COMMIT=$(git rev-parse HEAD)
CHAVE=ID_NAO_SECRETO_HMAC
SHA=1 # substituir pelo valor realmente exibido no serial
BASE="dados/recoleta_${SESSAO}"
mkdir -p "$BASE/diagnostico" "$BASE/principal"

# Recriar ARGS quando mudar build, chave, modo Wi-Fi ou configuração SHA.
M=hmac
N=1
PS=1
MODO=min_modem
ARGS=(--host "$HOST" --port 8883 --sessao "$SESSAO" --rede "$REDE" --versao-firmware "${COMMIT};auth=${N};ps=${PS}" --core-esp32 "$CORE" --bibliotecas-firmware "$LIBS" --id-chave "$CHAVE" --wifi-ps "$MODO" --sha-hw-config "$SHA")
```

Antes de A, gravar HMAC com `PS=1`, conferir serial e fazer o teste diagnóstico de 2 comandos abaixo. Reiniciar antes de A e B, separadamente. Executar uma linha por vez:

```bash
python3 executar_rodada_metricas.py hmac "${ARGS[@]}" --tipo-coleta diagnostico --repeticoes 2 --csv "$BASE/diagnostico/smoke_hmac_min_modem.csv"
python3 executar_experimento_acumulo.py hmac isolado "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/min_modem" --repeticoes 50 --intervalo-ms 3000 --espera-cauda 60 --observacoes 'HMAC diagnóstico A; conferir logs de rede'
python3 executar_experimento_acumulo.py hmac sequencia "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/min_modem" --repeticoes 50 --intervalo-ms 50 --espera-cauda 60 --observacoes 'HMAC diagnóstico B; conferir logs de rede'
```

Depois gravar HMAC com `PS=0`, conferir o serial, atualizar `PS=0`, `MODO=none`, `SHA` (valor real) e recriar `ARGS` com a linha anterior. Reiniciar antes de C e D, separadamente:

```bash
python3 executar_experimento_acumulo.py hmac isolado "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/none" --repeticoes 50 --intervalo-ms 3000 --espera-cauda 60 --observacoes 'HMAC diagnóstico C; conferir logs de rede'
python3 executar_experimento_acumulo.py hmac sequencia "${ARGS[@]}" --tipo-coleta diagnostico --diretorio-saida "$BASE/diagnostico/none" --repeticoes 50 --intervalo-ms 50 --espera-cauda 60 --observacoes 'HMAC diagnóstico D; conferir logs de rede'
```

Conferir 50 envios por rodada, perdas/rejeições, confirmação e telemetria. Comparar mediana e p95 de confirmação, tempo total de autenticação e `criptografico_us` entre os modos. Se a diferença isolado/sequencial diminuir com `none`, isso apoia a hipótese do modem-sleep, mas não estabelece causalidade exclusiva. Guardar os CSVs, metadados e logs; não selecionar somente resultados favoráveis. Se o tempo permitir, repetir o bloco nas mesmas condições e registrar a ordem de execução.

Para a coleta principal, recomendamos `PS=0` em todos os cinco mecanismos para reduzir a influência do modem-sleep. Se a equipe optar por `PS=1`, aplicar igualmente aos cinco e documentar a escolha. Não trocar esse parâmetro durante a coleta principal. Consultar também `docs/diagnostico_wifi_sha.md` para registrar o backend de SHA.

## 4. Saldo XMSS — antes de qualquer assinatura XMSS

Somente no emissor autoritativo e na pasta `emissor`:

```bash
python3 -c 'from pathlib import Path; import estado_xmss as e; s=e.status(Path("keys/xmss_privada.bin")); print("indice",s.proximo_indice,"restantes",s.restantes,"id",s.impressao_digital)'
```

O código atual usa 1023 índices efetivos por chave de altura 10 (limite teórico de 1024; a implementação evita a última folha). A matriz consome 2 índices da chave autorizada, caracterização 50, isolado 200 e sequência 200; com 2 comandos de validação são 454, mais 5 se o teste de reinício for repetido. Reservar margem para falhas/assinaturas já geradas. Se o saldo não permitir, interromper e decidir com a equipe; nunca restaurar o estado. A chave errada da matriz é descartável e independente. Registrar índice e impressão digital não secreta antes/depois; uma assinatura pré-gerada, mesmo não publicada, consome índice. Não usar processos concorrentes. Para repetir a persistência após reinício do emissor, usar cinco comandos legítimos em processos separados com sequência crescente, sem restaurar a chave; registrar os índices e não misturar com a coleta principal.

## 5. Coleta principal — cinco mecanismos

Confirmar com o professor o requisito de firmware. Compilar e validar todos os mecanismos, mantendo a mesma revisão, opções, rede, broker e modo Wi-Fi. Usar a mesma geração de chave autorizada por mecanismo durante todos os seus cenários. Para cada mecanismo, manter `SESSAO`, `REDE`, `CORE`, `COMMIT`, modo Wi-Fi e condições de rede; ajustar `M`, `N`, `CHAVE`, `SHA` conforme mecanismo e serial, atualizar `PS`/`MODO` para o modo fixo escolhido e recriar `ARGS` do passo 3. Testar 2 comandos antes de cada mecanismo; para XMSS conferir saldo antes. Usar o diretório `principal` apenas para as rodadas definitivas. Se uma rodada tiver de ser repetida, usar sufixo novo para não sobrescrever evidência.

```bash
# Reiniciar placa e aguardar conexão ANTES de cada linha (exceto a criação de pasta).
# Para o HMAC já validado no mesmo build/modo, não é necessário repetir o smoke.
python3 executar_rodada_metricas.py "$M" "${ARGS[@]}" --tipo-coleta diagnostico --repeticoes 2 --csv "$BASE/diagnostico/smoke_${M}_${MODO}.csv"
python3 executar_matriz_ataques.py "$M" "${ARGS[@]}" --tipo-coleta principal --csv "$BASE/principal/matriz_${M}.csv"
python3 executar_rodada_metricas.py "$M" "${ARGS[@]}" --tipo-coleta principal --repeticoes 50 --intervalo-ms 1000 --csv "$BASE/principal/metricas_${M}.csv"
python3 executar_experimento_acumulo.py "$M" isolado "${ARGS[@]}" --tipo-coleta principal --diretorio-saida "$BASE/principal" --repeticoes 200 --intervalo-ms 3000 --espera-cauda 60 --observacoes 'Registrar broker/TLS e condições reais'
python3 executar_experimento_acumulo.py "$M" sequencia "${ARGS[@]}" --tipo-coleta principal --diretorio-saida "$BASE/principal" --repeticoes 200 --intervalo-ms 50 --espera-cauda 60 --observacoes 'Registrar broker/TLS e condições reais'
```

Repetir para `hmac`, `ed25519`, `mldsa44`, `falcon512`, `xmss`. O cenário sequencial de ML-DSA-44 deve ter 200 envios, e não os 150 da coleta histórica. A matriz deve resultar em 4/4: legítimo aceito, adulterado e chave não autorizada rejeitados por autenticação, replay rejeitado por sequência. Não prosseguir após divergência até entender a causa. Não descartar confirmações tardias; aguardar integralmente os 60 s após último envio nas rodadas de latência. O cenário isolado leva cerca de 10 min de publicação por mecanismo, mais 60 s de espera. Se houver desconexão ou falha de infraestrutura, registrar o incidente e excluir a rodada da comparação, sem apagar dados; guardar terminal/serial porque os scripts podem não salvar CSV parcial. Não excluir perdas ou outliers de uma rodada válida só por serem altos. Para uma sessão interrompida com alteração de ambiente, iniciar nova sessão comparável, respeitando o saldo XMSS.

## 6. Entrega para Larissa

Compartilhar a pasta `dados/recoleta_<SESSAO>` (CSV por comando, agregados, `.ambiente.json`), logs seriais de diagnóstico e coletas, identificação do commit e opções de compilação, versões das bibliotecas/core, registros da configuração SHA, resultados da inspeção de bibliotecas e consumo de índices XMSS (sem chaves privadas). O diário de índices completo deve permanecer no emissor autoritativo; enviar apenas registros não secretos de consumo.

Conferir 20 casos de matriz e 50/200/200 publicações por mecanismo nas rodadas principais, campos de instrumentação em confirmações válidas, timestamps coerentes, intervalos reais, metadados de rede/chave/build e os quatro diagnósticos HMAC de 50 envios. Não enviar credenciais Wi-Fi, chaves, certificados privados nem capturas de rede não revisadas. Preservar dados anteriores: a rodada `1795798445` foi excluída da estatística por falha de conexão relatada, não por desempenho criptográfico. Os resultados simulados não entram no artigo.

## Limitações

As alterações foram preparadas sem placa. A telemetria e o buffer MQTT mínimo maior alteram memória/tempo observados: comparar somente a recoleta. `processamento_ate_ack_us` exclui a própria publicação de métricas, espera anterior ao callback e espera de rede. O intervalo do emissor não equivale ao de chegada ao ESP32. A macro SHA indica configuração do SDK, não uso por chamada; verificar o backend como descrito no documento complementar. A definição do modo Wi-Fi após reconexão não torna rodadas com desconexão válidas.
