# Projeto PQC em IoT — ESP32 / MQTT / HMAC · Ed25519 · ML-DSA-44

Repositório experimental do artigo *"Custo da autenticação pós-quântica em
dispositivos IoT restritos"*. Este README cobre o estado da **Fase 1
(Preparação do ambiente)**; as pastas das fases seguintes existem apenas
como esqueleto e serão preenchidas progressivamente.

## Estrutura do repositório

```
projeto-pqc-iot/
├── firmware/                    Código que roda no ESP32 (Arduino/arduino-esp32)
│   ├── common/                  Código compartilhado entre sketches (ex.: métricas)
│   │   └── metrics_helper.h
│   ├── fase1_hello_led/         Sketch 1: valida toolchain + GPIO + serial
│   │   └── fase1_hello_led.ino
│   ├── fase1_spike_hmac/        Sketch 2: spike de viabilidade — HMAC-SHA-256 (mbedtls)
│   │   └── fase1_spike_hmac.ino
│   ├── fase1_spike_ed25519/     Sketch 3: spike de viabilidade — Ed25519 (libsodium)
│   │   └── fase1_spike_ed25519.ino
│   ├── fase1_spike_mldsa/       Sketch 4: spike de viabilidade — ML-DSA-44
│   │   └── fase1_spike_mldsa.ino
│   ├── fase1_mqtt_smoke_test/   Sketch 5: publish/subscribe de teste, sem TLS, sem autenticação
│   │   └── fase1_mqtt_smoke_test.ino
│   └── fase1_mqtt_tls_test/     Controle do LED por MQTT/TLS na porta 8883
│       ├── fase1_mqtt_tls_test.ino
│       └── tls_ca.h
├── emissor/                     Cliente Python para os testes MQTT/TLS
│   └── teste_mqtt_tls.py         Publica comandos e confere as respostas do ESP32
├── experimentos/                (Fase 7+) scripts de coleta/análise — vazio por enquanto
├── mosquitto/
│   ├── mosquitto_fase1.conf     Config mínima do broker local para o smoke test (sem TLS)
│   ├── mosquitto_tls.conf       Config do broker local para o teste TLS
│   └── certs/                   Certificados públicos e extensão SAN do servidor
├── docs/
│   └── notas_fase1.md           Modelo para registrar os resultados do spike (preencher você)
└── README.md                    Este arquivo
```

Cada fase seguinte (2 a 9) ganha sua própria pasta/sketch dentro de
`firmware/`, `emissor/` e `experimentos/` conforme o roteiro de
implementação. Esta entrega cobre **apenas a Fase 1**.

## O que cada sketch da Fase 1 faz

| Sketch | Objetivo | Depende de |
| --- | --- | --- |
| `fase1_hello_led` | Confirma que a toolchain Arduino/arduino-esp32 está correta: pisca o LED e imprime na serial | Nenhuma lib externa |
| `fase1_spike_hmac` | Spike de viabilidade do HMAC-SHA-256 via mbedtls (já embutido no core) | mbedtls (core) |
| `fase1_spike_ed25519` | Spike de viabilidade do Ed25519 via libsodium | Biblioteca `libsodium` — **precisa ser instalada/validada manualmente**, ver nota abaixo |
| `fase1_spike_mldsa` | Spike de viabilidade do ML-DSA-44 | Biblioteca candidata `mldsa-esp32` (ou PQClean como plano B) — **API não confirmada, ver nota abaixo** |
| `fase1_mqtt_smoke_test` | Confirma que o ESP32 publica/recebe no Mosquitto local, sem TLS e sem autenticação de aplicação (isso vem nas Fases 2 e 5) | `PubSubClient` + Mosquitto rodando |
| `fase1_mqtt_tls_test` | Controla o LED no GPIO 26 por MQTT/TLS, validando o certificado do broker | `PubSubClient`, `WiFiClientSecure` + Mosquitto com TLS |

## ⚠️ Notas importantes antes de compilar

1. **Pino do LED**: `fase1_hello_led` usa GPIO2 por padrão. O teste
   `fase1_mqtt_tls_test` usa GPIO26 conforme a montagem atual. Ajuste cada
   sketch ao pino real do LED utilizado.

2. **Ed25519 (libsodium)**: o port oficial do libsodium para ESP-IDF é
   distribuído como *componente gerenciado* (`idf.py add-dependency
   "espressif/libsodium"`), não como biblioteca comum do Arduino Library
   Manager. Isso provavelmente exige migrar o projeto para o modelo
   "Arduino como componente do ESP-IDF" (ou usar PlatformIO com os
   frameworks `espidf` + `arduino` combinados). O sketch
   `fase1_spike_ed25519.ino` foi escrito contra a API pública do libsodium
   (`crypto_sign_keypair`, `crypto_sign_detached`,
   `crypto_sign_verify_detached`), que é estável e documentada, mas **o
   processo de build/link ainda precisa ser configurado por você** — é
   exatamente o que este spike deve validar. Se esse arranjo não funcionar
   de primeira, a alternativa é compilar as fontes de referência do
   Ed25519 do PQClean ou do Monocypher diretamente dentro do sketch, sem
   depender do component manager.

3. **ML-DSA-44 — isto é um spike, não uma integração pronta**: eu não
   consegui confirmar, nesta pesquisa, o nome exato das funções expostas
   pela biblioteca Arduino `mldsa-esp32` (`NeuraiProject/mldsa-esp32`) —
   apenas que ela existe, lista arquitetura `esp32` e promete
   keygen/sign/verify para ML-DSA-44/65/87. **Não invento essa API.** O
   sketch `fase1_spike_mldsa.ino` está escrito com comentários `// TODO`
   exatamente nos pontos em que você precisa abrir o cabeçalho real da
   biblioteca (depois de instalá-la) e substituir pelos nomes de função
   corretos. Se a biblioteca não existir mais, não compilar, ou os nomes
   forem muito diferentes, o `README` dentro da própria pasta
   (`fase1_spike_mldsa/NOTAS.md`) explica o plano B com PQClean.

4. **Mosquitto**: suba o broker local apontando para o arquivo de
   configuração deste repositório:
   ```
   mosquitto -c mosquitto/mosquitto_fase1.conf -v
   ```
   Essa configuração é **apenas para o smoke test da Fase 1** (sem TLS,
   conexão anônima liberada). Para testar o transporte TLS antes da Fase 2,
   use a configuração `mosquitto/mosquitto_tls.conf` e o sketch separado
   `firmware/fase1_mqtt_tls_test`.

## Como rodar o spike de viabilidade (ordem recomendada)

1. Grave `fase1_hello_led` — confirme que o LED pisca e a serial imprime.
2. Grave `fase1_spike_hmac` — deve sempre funcionar (mbedtls já vem no core).
3. Tente `fase1_spike_ed25519` — ao primeiro erro de build, consulte a nota 2 acima.
4. Tente `fase1_spike_mldsa` — ao primeiro erro de build, consulte `firmware/fase1_spike_mldsa/NOTAS.md`.
5. Suba o Mosquitto e grave `fase1_mqtt_smoke_test`.
6. Preencha `docs/notas_fase1.md` com os resultados (compilou? heap mínimo observado? vetor de teste bateu?).

### Broker TLS e controle do LED pelo ESP32

O sketch `firmware/fase1_mqtt_tls_test` testa MQTT com TLS na porta 8883 e
controla o LED conectado ao GPIO 26. O PC que executa o broker e o ESP32
precisam estar na mesma rede Wi-Fi de 2,4 GHz. Hotspots e redes domésticas
com senha compartilhada funcionam; redes universitárias com portal cativo
ou autenticação individual podem não funcionar. O ESP32 também precisa de
acesso a NTP (UDP/123) para validar o período do certificado.

#### Preparar certificados e iniciar o broker

Os arquivos `ca.key` e `server.key` são chaves privadas e não são incluídos
no Git (`.gitignore` ignora `mosquitto/certs/*.key`). Ao clonar o projeto,
gere uma CA e um certificado de servidor próprios com OpenSSL. No PowerShell,
na raiz do repositório, obtenha primeiro o IPv4 do PC com `ipconfig`. Edite
`mosquitto/certs/server.ext` e ajuste o `subjectAltName` para incluir o
endereço atual do PC; o IP usado pelo ESP32 deve estar no SAN:

```ini
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:IP_DO_PC
```

Gere uma CA e o certificado do servidor:

```powershell
openssl genrsa -out mosquitto/certs/ca.key 2048
openssl req -x509 -new -key mosquitto/certs/ca.key -sha256 -days 3650 `
  -subj "/CN=CA-Laboratorio" `
  -addext "basicConstraints=critical,CA:TRUE" `
  -addext "keyUsage=critical,keyCertSign,cRLSign" `
  -out mosquitto/certs/ca.crt
openssl genrsa -out mosquitto/certs/server.key 2048
openssl req -new -key mosquitto/certs/server.key `
  -subj "/CN=localhost" -out mosquitto/certs/server.csr
openssl x509 -req -in mosquitto/certs/server.csr `
  -CA mosquitto/certs/ca.crt -CAkey mosquitto/certs/ca.key `
  -CAcreateserial -out mosquitto/certs/server.crt -days 365 -sha256 `
  -extfile mosquitto/certs/server.ext
```

Copie o conteúdo PEM de `mosquitto/certs/ca.crt` para `BROKER_CA_CERT` em
`firmware/fase1_mqtt_tls_test/tls_ca.h`. No sketch
`fase1_mqtt_tls_test.ino`, ajuste `WIFI_SSID`, `WIFI_SENHA` e `MQTT_HOST`
para sua rede e para o IPv4 do PC. Não compartilhe nem versione a senha do
Wi-Fi ou os arquivos `.key`. Atualize também `CERTIFICADO_VALIDO_DESDE` com
o timestamp Unix de início de validade do novo `server.crt`. Obtenha esse
valor no PowerShell:

```powershell
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path .\mosquitto\certs\server.crt).Path)
([DateTimeOffset]$cert.NotBefore.ToUniversalTime()).ToUnixTimeSeconds()
```

Com Docker Desktop ativo, inicie o broker no PowerShell:

```powershell
$mosquittoConfig = (Resolve-Path .\mosquitto).Path
docker run -d --name pqc-mosquitto-tls -p 8883:8883 `
  --mount "type=bind,source=$mosquittoConfig,target=/mosquitto/config,readonly" `
  eclipse-mosquitto:2 mosquitto -c /mosquitto/config/mosquitto_tls.conf
```

Se já existir um contêiner chamado `pqc-mosquitto-tls`, use
`docker start pqc-mosquitto-tls` em vez de criá-lo novamente. Confirme a
porta com `Test-NetConnection IP_DO_PC -Port 8883`.

#### Gravar e controlar o LED

No Arduino IDE, instale o pacote de placas ESP32 e a biblioteca PubSubClient.
Abra `firmware/fase1_mqtt_tls_test/fase1_mqtt_tls_test.ino`, selecione
**ESP32 Dev Module** e a porta serial correta, compile e carregue. Abra o
Monitor Serial em 115200 baud. Aguarde as mensagens de Wi-Fi conectado,
horário sincronizado e MQTT/TLS conectado.

Esta build seleciona um único autenticador por compilação. O padrão é
`MECANISMO_HMAC_SHA256` (HMAC-SHA-256; a build ESP32 4.x usa PSA Crypto, e o
spike valida o mesmo algoritmo via mbedTLS). A placa verifica
o MAC do payload canônico `device_id(4) || operação(1) || sequência(4)` antes
de tocar no GPIO; somente depois publica `aceito`. Um MAC incorreto gera
`rejeitado/autenticacao-invalida` e não avança a sequência. O sketch não ativa
Ed25519 ou ML-DSA no ESP32: cada uma precisa de uma build e implementação de
verificação próprias para a placa.

Antes do teste MQTT, rode os vetores autenticados fora do broker, uma build
por mecanismo (cada execução cobre exemplos válidos e payloads adulterados):

```powershell
python -m pip install -r emissor\requirements.txt
python emissor\verificar_exemplos.py --mecanismo hmac-sha256
python emissor\verificar_exemplos.py --mecanismo ed25519
python emissor\verificar_exemplos.py --mecanismo ml-dsa-44
```

O terceiro comando usa `dilithium-py`, já declarado em
`emissor/requirements.txt`. Gere as chaves e exemplos antes de executar os
vetores:

```powershell
python emissor\gerar_chaves.py
python emissor\gerar_exemplos.py
```

`gerar_chaves.py` também atualiza `firmware/fase1_mqtt_tls_test/auth_keys.h`,
incluído pelo sketch sem copiar arquivos manualmente. Esses materiais são
chaves e vetores de teste; gere chaves próprias antes de qualquer uso fora do
experimento.

Com o cliente de teste Python, execute os comandos na raiz do repositório
(PowerShell). Comece com a sequência 1 depois de reiniciar o ESP32:

```powershell
python emissor\teste_mqtt_tls.py ligar 1 --host IP_DO_PC
python emissor\teste_mqtt_tls.py desligar 2 --host IP_DO_PC
python emissor\teste_mqtt_tls.py mac-invalido 3 --host IP_DO_PC
```

O LED deve ligar e apagar; comandos válidos terminam com `TESTE PASSOU` após
receber a confirmação no tópico `status/esp32-teste`. O caso `mac-invalido`
deve ser rejeitado, sem alterar o LED nem avançar a sequência. Para verificar
a rejeição de comando malformado, use
`python emissor\teste_mqtt_tls.py malformado 3 --host IP_DO_PC`.

#### Repetir os testes de aceitação da tarefa

Depois de reiniciar o ESP32 (sequência volta a 1), execute 50 comandos
consecutivos e valide que todos retornam `TESTE PASSOU`:

```powershell
for ($seq = 1; $seq -le 50; $seq++) {
    if (($seq % 2) -eq 1) { $acao = "ligar" } else { $acao = "desligar" }
    python emissor\teste_mqtt_tls.py $acao $seq --host IP_DO_PC
    if ($LASTEXITCODE -ne 0) { throw "Falhou na sequência $seq" }
}
```

Teste o limite de payload (128 bytes aceitos; 129 rejeitados):

```powershell
python emissor\teste_mqtt_tls.py limite-128 51 --host IP_DO_PC
python emissor\teste_mqtt_tls.py exceder-128 52 --host IP_DO_PC
```

Para verificar reconexão, reinicie o broker com
`docker restart pqc-mosquitto-tls`, aguarde o Monitor Serial mostrar a
reconexão e envie o próximo comando válido:

```powershell
python emissor\teste_mqtt_tls.py ligar 52 --host IP_DO_PC
```

O IP do PC pode mudar quando se troca de rede ou reconecta ao hotspot. Se
mudar, atualize `MQTT_HOST`, o SAN em `server.ext`, regenere `server.crt`,
atualize `CERTIFICADO_VALIDO_DESDE` e reinicie o broker. A CA permanece a
mesma se ela não for regenerada. Registre os resultados em
`docs/notas_fase1.md`.
