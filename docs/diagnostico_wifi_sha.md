# Diagnóstico complementar — Wi-Fi e aceleração SHA

Este documento atende às pendências explícitas da Entrega 2 reiteradas na Entrega 3. Não altera o protocolo de mensagens, as assinaturas ou as chaves.

## 1. Wi-Fi

A documentação da Espressif para ESP32 explica que `WIFI_PS_MIN_MODEM` é o modo padrão do modem-sleep, que a espera por DTIM pode aumentar o atraso de recebimento e que `esp_wifi_set_ps(WIFI_PS_NONE)` desativa essa economia de energia. O modo efetivo é consultado por `esp_wifi_get_ps()` depois de configurar o driver. Não inferir a configuração histórica exclusivamente pelo padrão do SDK: a camada Arduino e a configuração local podem influenciá-la.

O seletor `WIFI_PS_EXPERIMENTO` e a conferência no serial tornam possível o teste HMAC 2 × 2 detalhado em `roteiro_isabelle.md`. Os registros `.ambiente.json` armazenam o modo confirmado, configuração SHA e classificação diagnóstico/principal informados pelo operador. O script não lê automaticamente o serial; copiar os valores observados, não os presumidos. O modo Wi-Fi deve ser idêntico nos cinco builds principais.

## 2. Aceleração SHA: inspeção das bibliotecas

O ESP32 possui suporte a aceleração SHA no SDK. `CONFIG_MBEDTLS_HARDWARE_SHA` controla a disponibilidade do caminho acelerado no Mbed TLS. O firmware registra a macro efetiva no serial (`sha_hw_config=0/1`) e a versão do ESP-IDF. Macro habilitada não prova que cada chamada usa hardware: o caminho depende do backend, algoritmo e condições da execução.

Auditoria estática sobre a versão do projeto enviada pela equipe:

| Mecanismo | Evidência do código no ESP32 | Conclusão até validação do build |
|---|---|---|
| HMAC-SHA-256 | `esp32_autenticador_mqtt.ino`: `psa_import_key`, `psa_mac_verify(...PSA_ALG_HMAC(PSA_ALG_SHA_256)...)`, `psa_destroy_key` | Usa PSA Crypto; investigar o backend de MAC/hash compilado. A macro Mbed TLS, isoladamente, não comprova o uso do periférico. |
| Ed25519 | `monocypher-ed25519.c`: `sha512_compress`, `crypto_sha512_*`, `crypto_ed25519_check` | Implementação própria de SHA-512 em software; não foi identificada chamada ao SHA acelerado do SDK nesse caminho. |
| ML-DSA-44 | `esp32_autenticador_mqtt.ino`: `#include <MLDSA44.h>`, `MLDSA44::verify` | Biblioteca Arduino externa `mldsa`; fontes da versão instalada não estão no ZIP. O algoritmo utiliza SHAKE, que não é SHA-256/512. Verificar implementação instalada e registrar evidência antes de concluir. |
| Falcon-512 | `src/falcon/shake.c`: `process_block` e `i_shake256_*`; referência integrada | Implementação própria de SHAKE256; não foi identificada chamada ao acelerador SHA-2 do SDK nesse caminho. |
| XMSS-SHA2_10_256 | `src/xmss/hash.c`: `SHA256` mapeada para `mbedtls_sha256` no ESP32 | Usa o backend SHA-256 do Mbed TLS, potencialmente acelerado conforme configuração e disponibilidade. O uso efetivo em cada chamada não está comprovado. |

### Como registrar a evidência no computador que compila

1. Guardar `arduino-cli core list`, `arduino-cli lib list`, commit e opções de compilação. Fazer build com `--verbose` se necessário e guardar o trecho de seleção das bibliotecas (não divulgar credenciais presentes no ambiente). Confirmar `mecanismo`, `idf`, `sha_hw_config` e `wifi_ps` no serial de cada binário.
2. Consultar a pasta de instalação do core ESP32 e da biblioteca `mldsa` indicada pela saída de compilação. No Windows, a biblioteca pode estar na pasta de sketchbook definida por `arduino-cli config dump`; não presumir um caminho fixo. No SDK instalado, verificar `sdkconfig.h` e o backend PSA/Mbed TLS correspondente à versão usada. Na biblioteca `mldsa`, seguir a chamada `MLDSA44::verify` até as funções de hash; registrar nomes de arquivos e chamadas SHAKE/Keccak. Não substituir a biblioteca.
3. Quando houver fontes, mapa do linker e/ou símbolos do binário disponíveis, verificar quais caminhos PSA/Mbed TLS e de hash estão vinculados; presença de símbolos não comprova que uma chamada específica usou hardware. Se não houver evidência suficiente, registrar explicitamente `uso efetivo não confirmado`. Não modificar macros do SDK nem tentar medir dois SDKs diferentes na coleta principal.
4. Para o HMAC, na caracterização, usar `tempo_verificacao_us` (total), `preparacao_us` (inclui atributos/importação da chave), `criptografico_us` (chamada `psa_mac_verify`), `liberacao_us`, `decodificacao_us` e `canonizacao_us`. Comparar distribuições e não subtrair medianas como se fossem partes medidas do mesmo comando. A soma pode diferir do total pela instrumentação e código auxiliar. Não otimizar a preparação antes de medir o que foi questionado.

Não é obrigatório implementar um benchmark separado de SHA ou substituir bibliotecas para testar essa hipótese; a inspeção e a configuração registradas são evidências distintas da comprovação dinâmica do uso do periférico. Se o backend PSA ou a biblioteca externa não puderem ser inspecionados, informar essa limitação à equipe, em vez de afirmar aceleração sem evidência. As coletas não devem ser interpretadas como comparação abstrata de algoritmos independentes das implementações.

## Referências oficiais

- Espressif, ESP-IDF v5.5, Wi-Fi Driver, seção *Station Sleep*: https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32/api-guides/wifi.html
- Espressif, ESP-IDF, Mbed TLS (hardware SHA): https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/protocols/mbedtls.html
- Arduino CLI, opções de compilação: https://docs.arduino.cc/arduino-cli/commands-reference/arduino-cli_compile

As páginas explicam o comportamento do SDK; a versão efetivamente instalada deve ser registrada no experimento.
