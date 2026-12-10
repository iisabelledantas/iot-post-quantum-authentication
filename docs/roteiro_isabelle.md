# Roteiro de recoleta — Isabelle

**Não iniciar a coleta definitiva antes de validar os cinco builds e a telemetria.** Usar a máquina que possui o estado autoritativo XMSS (Linux/WSL, se já for o ambiente original; não copiar/restaurar a chave para migrar). O módulo `estado_xmss` usa `fcntl` e as referências C usam `.so`, portanto Python nativo Windows não é suportado para XMSS. Não gerar/substituir chaves. Não usar as chaves do ZIP. Os testes simulados não verificam a criptografia ou a placa.

## 1. Preparação (terminal Bash)

Aplicar o patch revisado uma única vez sobre a versão original correspondente ao ZIP, com `git apply --check` antes. Se o patch anterior já foi aplicado, não aplicar o consolidado por cima: comparar o diff e integrar apenas as diferenças, ou usar uma cópia limpa da versão original. Revisar `git status` e registrar o commit efetivamente compilado; não incluir segredos. Na raiz do repositório:

```bash
python3 -m pip install -r emissor/requirements.txt
python3 emissor/teste_recoleta_simulada.py
arduino-cli core list
arduino-cli lib list
arduino-cli board list
```

Usar core 3.3.11 e versões de bibliotecas já validadas no projeto, registrando as versões reais (não atualizar arbitrariamente). Se as referências C não estiverem disponíveis/compatíveis, executar `bash emissor/refs_c/build_libs_host.sh` no ambiente Linux do emissor. Não executar scripts de geração de chaves. Confirmar correspondência entre chaves autorizadas e firmware sem expor segredos. O broker deve ser a mesma instância TLS 8883 com certificado cujo SAN corresponde ao host usado. Registrar versão/imagem exata, rede, placa, parâmetros TLS e configuração MQTT; manter tudo constante. Evitar outras publicações no tópico durante a coleta. Não iniciar vários emissores.

## 2. Compilar e gravar cada mecanismo

Seletores: 1=hmac, 2=ed25519, 3=mldsa44, 4=falcon512, 5=xmss. Uma compilação por mecanismo, mesma revisão de código, mesmas opções (exceto seletor), não um único binário. Confirmar com professor se isso satisfaz "mesmo firmware" antes da coleta final.

```bash
# Na raiz; ajustar porta conforme arduino-cli board list
PORTA=/dev/ttyUSB0
N=1
arduino-cli compile --fqbn esp32:esp32:esp32 \
  --build-property "compiler.cpp.extra_flags=-DMECANISMO_AUTH=$N" \
  --build-property "compiler.c.extra_flags=-DMECANISMO_AUTH=$N" \
  --output-dir "/tmp/iot-recoleta-$N" firmware/esp32_autenticador_mqtt
arduino-cli upload -p "$PORTA" --fqbn esp32:esp32:esp32 \
  --input-dir "/tmp/iot-recoleta-$N" firmware/esp32_autenticador_mqtt
```

Repetir para N=1..5. Se falhar, interromper e guardar mensagem de compilação/upload. Aguardar conexão no serial e verificar o mecanismo anunciado. Registrar serial, sem divulgar credenciais. Reiniciar ESP32 antes de cada rodada para zerar contador anti-replay e mínimos de memória; aguardar reconexão. Não reiniciar/restaurar estado de assinatura XMSS.

## 3. Saldo XMSS (antes de qualquer teste que assine)

Na pasta `emissor`, executar somente no emissor autoritativo:

```bash
python3 -c 'from pathlib import Path; import estado_xmss as e; s=e.status(Path("keys/xmss_privada.bin")); print("indice",s.proximo_indice,"restantes",s.restantes,"id",s.impressao_digital)'
```

A matriz consome 2 índices da chave autorizada (confirmado no código), caracterização 50, isolado 200 e sequência 200: total 452, além dos diagnósticos e eventual teste de reinício (5 propostos). Reservar margem para falhas. Se saldo insuficiente, interromper e decidir com equipe; nunca restaurar estado. Assinaturas pré-geradas, mesmo não publicadas, consomem índices. Registrar antes/depois de cada rodada. Não correr testes concorrentes. Chave errada da matriz é descartável e independente.

## 4. Comandos de coleta

Na pasta `emissor`, preencher valores REAIS (exemplos abaixo são placeholders; não copiar literalmente). Manter ID de sessão e rede para todos os mecanismos. Trocar M e CHAVE conforme build. Usar ID não secreto da geração da chave; para HMAC, rótulo administrativo, não a chave. Commit deve corresponder ao código compilado. Usar nomes de saída novos.

```bash
M=hmac
HOST=IP_REAL_DO_BROKER
SESSAO=ID_DA_SESSAO
REDE=ID_NAO_SECRETO_DA_REDE
FW=COMMIT_E_CONFIGURACAO_REAL
CORE=3.3.11
LIBS='PubSubClient=VERSAO_REAL;mldsa=VERSAO_REAL;refs=REVISAO_REAL'
CHAVE=ID_DA_CHAVE_ATUAL
ARGS=(--host "$HOST" --port 8883 --sessao "$SESSAO" --rede "$REDE" --versao-firmware "$FW" --core-esp32 "$CORE" --bibliotecas-firmware "$LIBS" --id-chave "$CHAVE")
```

Primeiro testar 2 comandos com `executar_rodada_metricas.py "$M" "${ARGS[@]}" --repeticoes 2 --csv "dados/diagnostico_${SESSAO}_${M}.csv"`. Verificar ACK, campos de telemetria preenchidos, timestamps e serial. Para XMSS isso gasta 2 índices. Não incluir diagnóstico na coleta principal. Reiniciar placa e esperar conexão antes de cada um dos seguintes comandos, individualmente (não executar em sequência automática sem reinicializar):

```bash
python3 executar_matriz_ataques.py "$M" "${ARGS[@]}" --csv "dados/matriz_${SESSAO}_${M}.csv"
python3 executar_rodada_metricas.py "$M" "${ARGS[@]}" --repeticoes 50 --intervalo-ms 1000 --csv "dados/metricas_${SESSAO}_${M}.csv"
python3 executar_experimento_acumulo.py "$M" isolado "${ARGS[@]}" --repeticoes 200 --intervalo-ms 3000 --espera-cauda 60 --observacoes 'Registrar broker/TLS e condições reais'
python3 executar_experimento_acumulo.py "$M" sequencia "${ARGS[@]}" --repeticoes 200 --intervalo-ms 50 --espera-cauda 60 --observacoes 'Registrar broker/TLS e condições reais'
```

A matriz deve resultar em 4/4: legítimo aceito, adulterado e chave errada rejeitados por autenticação, replay rejeitado por sequência. Não prosseguir após divergência até entender a causa. Repetir para ed25519, mldsa44, falcon512 e xmss. Isolado leva cerca de 10 min de publicação por mecanismo mais 60 s de cauda; não interromper a espera. Na ocorrência de desconexão, registrar o erro e excluir a rodada das comparações; não apagar registros. Os scripts podem não salvar CSV parcial se houver exceção, portanto guardar saída do terminal e registrar manualmente o incidente. Para o teste de reinício XMSS, executar cinco comandos legítimos em processos separados usando sequência crescente, sem restaurar a chave, registrando índices antes/depois; não repetir a matriz por acidente.

## 5. Entrega

Enviar CSVs individuais, agregados e arquivos `.ambiente.json`, registros de consumo de índices (sem chave privada), logs seriais revisados, versões e identificação da sessão. Verificar 50/200/200 publicações por mecanismo, ausência de campos de telemetria vazios para mensagens confirmadas, ACK >= publicação e intervalos reais próximos do esperado. Não descartar outliers só por serem altos. Registrar perda de mensagens e falhas de infraestrutura separadamente. A rodada histórica 1795798445 não integra a comparação (falha de conexão relatada). Não enviar arquivos de chaves, senhas Wi-Fi ou certificados privados. Não tratar resultados simulados como dados do artigo.

## Limitações

O patch foi testado sem hardware usando MQTT simulado; não foi compilado com Arduino CLI, nem executado contra Mosquitto/TLS real. A telemetria adicional e o buffer mínimo maior alteram os custos; usar apenas as novas coletas para comparar mecanismos. `processamento_ate_ack_us` não inclui publicação da própria telemetria ou espera antes do callback. Intervalos do emissor não equivalem a chegadas no ESP32. Registrar e discutir essas limitações.
