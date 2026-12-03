# Viabilidade técnica Falcon-512 / XMSS — Etapa 1: pesquisa de bibliotecas

> **Status do escopo:** aguardando validação do professor. Este documento é
> **apenas análise de viabilidade técnica**. Não contém e não planeja
> resultados de desempenho. Nenhum código de Falcon ou XMSS foi compilado ou
> executado pela equipe até esta data (2026-12-02).

## Níveis de confiança usados

| Nível | Significado |
|---|---|
| **testado** | executado pela equipe, com evidência no repositório |
| **documentado** | afirmado na documentação ou no código-fonte da biblioteca (lido, não executado) |
| **inferido** | dedução nossa a partir do código ou da documentação, ainda não confirmada |
| **não confirmado** | não encontramos fonte; é uma lacuna em aberto |

Até agora **nada está no nível "testado"**.

## Ambiente local (verificado em 2026-12-02)

- Core Arduino-ESP32 instalado: **3.3.11** (a skill do projeto cita 4.x; o que está instalado é 3.3.11).
- Arduino IDE 2.3.10 (AppImage); `arduino-cli` não está no PATH.
- Host: gcc 13.3, headers OpenSSL presentes (`/usr/include/openssl/sha.h`), Python 3.12.
- Nenhuma placa conectada (`/dev/ttyUSB*` / `/dev/ttyACM*` ausentes) no momento da verificação.

---

## Falcon-512

### Candidato principal: implementação de referência (Thomas Pornin, falcon-sign.info)

| Item | Informação | Confiança |
|---|---|---|
| Fonte | https://falcon-sign.info/impl/falcon.h.html | — |
| Licença | Permissiva estilo MIT ("Copyright (c) 2017-2019 Falcon Project") | documentado |
| Chave pública (logn=9) | 897 bytes (`FALCON_PUBKEY_SIZE(9)`) | documentado |
| Assinatura PADDED | **666 bytes, tamanho fixo** (`FALCON_SIG_PADDED_SIZE(9)`) | documentado |
| Assinatura COMPRESSED | variável, média ~652 B, máximo 752 B | documentado |
| Assinatura CT | 809 bytes | documentado |
| Buffer temporário de verificação | 4097 bytes (`FALCON_TMPSIZE_VERIFY(9)`) | documentado |
| Verificação usa ponto flutuante? | `vrfy.c` é só aritmética inteira mod 12289. `is_short` (em `common.c`) não foi lido | documentado (vrfy.c) / inferido (is_short) |
| Ponto flutuante na assinatura/keygen | Sim. Opções `FALCON_FPNATIVE` (double nativo) ou `FALCON_FPEMU` (emulação inteira) | documentado |
| Porte testado em ESP32 por terceiros | Nenhuma biblioteca dedicada encontrada | não confirmado |

**Observações:**

- O ESP32 (LX6) tem FPU **apenas de precisão simples**. Como o ESP32 só vai
  **verificar**, isso não deveria importar, mas é preciso confirmar na
  compilação se basta incluir só os arquivos do caminho de verificação.
  Se a biblioteca inteira for compilada, usar `FALCON_FPEMU`. (inferido)
- **Formato:** usar **PADDED (666 B)** e chamar a verificação com
  `FALCON_SIG_PADDED` explícito. A documentação avisa que `sig_type = 0`
  (formato inferido pelo cabeçalho) torna a assinatura maleável.
  Com tamanho fixo, `AUTENTICADOR_BYTES = 666` (1332 caracteres hex) em
  `limites_mensagem.h`.
- O SHAKE256 (hash de nonce‖mensagem) é interno à biblioteca, então não
  depende de mbedTLS/PSA.

### Referência de terceiros sobre ESP32 (não utilizável como base)

Artigo MDPI *Appl. Sci.* 2026, 16(12), 5781 (https://www.mdpi.com/2076-3417/16/12/5781).
Ele relata Falcon-512 rodando num ESP32-WROOM (ESP32-D0WDQ6), mas:

- não informa qual implementação usou (PQClean, liboqs, referência...);
- não informa a pegada de RAM, pilha ou flash do Falcon-512;
- os tempos de verificação são **internamente inconsistentes** (0,001 ms
  na Tabela 7 vs 0,56 ms na seção 6.5.2).

Por isso o artigo **não serve** como evidência de compatibilidade nem de
desempenho. O repositório citado (`daia-code/pqc-embedded-amd`) não foi inspecionado.

### Lado emissor (Python)

| Opção | Situação |
|---|---|
| Compilar a referência C no host e chamar via `ctypes` | **Recomendado.** Usa o mesmo código e o mesmo formato do verificador do ESP32. (inferido) |
| `falcon-python` (PyPI, Rust/PyO3) | Não confirmamos que o formato de bytes é compatível com a referência C |
| `falcon-signature` / `tprest/falcon.py` | Implementação de referência em Python, não é para produção. Compatibilidade de formato não confirmada |
| `liboqs-python` | Possível, mas exige compilar a liboqs. Não avaliado em detalhe |

---

## XMSS (RFC 8391)

### Parâmetro proposto: XMSS-SHA2_10_256 (altura 10, 1024 assinaturas por chave)

| Item | Informação | Confiança |
|---|---|---|
| Assinatura | **2500 bytes** (4 índice + 32 + 67·32 WOTS + 10·32 caminho) | documentado (calculado das fórmulas de `params.c`) |
| Chave pública | 64 bytes (+4 bytes de OID = 68) | documentado / OID inferido |
| Chave secreta | 132 bytes (+4 de OID). **O índice fica dentro da chave secreta** | documentado |
| Assinaturas por chave | 2^10 = 1024 | documentado |

### Candidato para o emissor: `xmss-reference` (Hülsing & Rijneveld)

- Fonte: https://github.com/XMSS/xmss-reference — licença **CC0**. (documentado)
- `xmss_sign` lê o índice da chave secreta, grava `idx+1` **só em memória**
  e não faz I/O. O código traz o comentário "THIS IS WHERE PRODUCTION
  IMPLEMENTATIONS WOULD UPDATE THE SECRET KEY". (documentado)
- Usa OpenSSL para SHA-2. Os headers do OpenSSL já existem no host. (documentado / verificado localmente)
- O README diz que o código é para validação cruzada e experimentação,
  não para produção. (documentado)
- Alternativa: `liboqs-python` (classe `StatefulSignature`), que exige
  compilar a liboqs com `-DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON`. (documentado)

### Candidatos para o verificador no ESP32

**A) `sp800-208-xmss-esp32`** (https://github.com/samettonyali29/sp800-208-xmss-esp32)

| Item | Informação | Confiança |
|---|---|---|
| Licença | Apache-2.0. O NOTICE não menciona o código Keccak vindo de slhdsa-c (inconsistência a verificar) | documentado |
| Formato | Biblioteca Arduino (`architectures=esp32`) | documentado |
| Core testado pelo autor | **Arduino-ESP32 3.3.11**, a mesma versão instalada aqui | documentado (afirmação do autor) |
| Hardware | ESP32 original "tested on hardware, KAT suite passes". S2/S3/C3/C6 só compilados | documentado (afirmação do autor) |
| Compatibilidade | Chaves e assinaturas XMSS de árvore única "byte-identical" com `xmss-reference` | documentado (afirmação do autor) |
| SHA | Software por padrão. Acelerador opcional (`XMSS_ESP32_HW_SHA`) | documentado |
| Maturidade | **1 commit, 0 estrelas, v0.1.0**, URL anonimizada ("ANONYMIZED-FOR-REVIEW") | documentado |

Os números de footprint e de tempo do autor **não são reproduzidos aqui**,
porque não foram confirmados pela equipe.

**B) Portar o caminho de verificação do `xmss-reference`**, trocando o SHA-256
do OpenSSL pelo PSA/mbedTLS que o firmware já usa no HMAC (`psa/crypto.h`).
Assim emissor e verificador usam o mesmo código-base. (inferido; esforço de porte não estimado)

**C) wolfSSL/wolfCrypt** tem XMSS nativo, inclusive só verificação.
Licença GPLv3/comercial. Não inspecionado.

### Onde fica o estado do XMSS (ponto de arquitetura)

Na nossa arquitetura **quem assina é o emissor Python (PC)**. O ESP32 só
verifica e guarda a chave pública. Logo:

- O índice que nunca pode ser reutilizado vive **no disco do emissor**,
  não na NVS do ESP32. O suporte a NVS da biblioteca (A) não se aplica
  ao nosso fluxo, que é só de verificação.
- Proposta (etapa 4): **write-ahead** no emissor. Antes de liberar a
  assinatura do índice *i*, gravar *i+1* em arquivo com `fsync` e
  substituição atômica (`os.replace`). Se o emissor cair, um índice é
  perdido, mas nunca reutilizado.
- O teste de reinício da etapa 4 é, portanto, um teste de reinício **do
  emissor**: matar o processo durante a assinatura e confirmar que o
  próximo índice é maior que todos os já emitidos.
- O índice vai dentro da assinatura (4 primeiros bytes). O anti-replay do
  ESP32 continua sendo a `sequencia` do payload canônico, como nos outros
  mecanismos.

### Limite de 1024 assinaturas por chave

Uma coleta no formato da Sprint 2 (contagem pelas linhas dos CSVs em
`emissor/dados/`) usa cerca de 2 × 200 (acúmulo) + 50 (métricas) + 4
(matriz) ≈ 454 assinaturas. Isso cabe em uma chave de altura 10, mas **duas
coletas completas esgotam a chave**. Depois disso é preciso gerar outra e
reprovisionar a chave pública no ESP32. Altura 16 evita o problema, mas a
geração da chave fica mais cara no emissor. (inferido)

### Tamanho na mensagem MQTT

2500 B → 5000 caracteres hex, um pouco acima do ML-DSA-44 (4840). O cálculo
em `limites_mensagem.h` já dimensiona o buffer a partir de `AUTENTICADOR_BYTES`.

---

## Resumo da etapa 1

| | Falcon-512 | XMSS-SHA2_10_256 |
|---|---|---|
| Biblioteca C com licença compatível | Sim: referência Pornin (MIT-like) | Sim: xmss-reference (CC0); sp800-208-xmss-esp32 (Apache-2.0) |
| Porte para ESP32 testado por terceiros | **Não encontrado** | Afirmado pelo autor de uma biblioteca imatura (1 commit), no core 3.3.11 |
| Emissor Python | Via ctypes sobre a referência C (proposta) | Via ctypes sobre xmss-reference, ou liboqs-python com flag experimental |
| Autenticador | 666 B (padded) | 2500 B |
| Chave pública no ESP32 | 897 B | 64 B (+4 OID) |
| Estado | Não tem | Índice no emissor (PC), persistido antes de cada assinatura |
| Situação | **Sem bloqueio conhecido; nada testado** | **Sem bloqueio conhecido; nada testado** |

**Nenhum dos dois pode ser declarado viável ainda.** A decisão (etapa 3) depende do teste mínimo isolado (etapa 2).

## Etapa 2 proposta (teste mínimo isolado, fora do MQTT)

1. **Host:** compilar a referência Falcon e o xmss-reference como bibliotecas
   compartilhadas. Em Python (ctypes): gerar chaves, assinar
   `struct.pack(">IBI", device_id, operacao, sequencia)`, conferir os tamanhos
   (897/666; 68/2500) e gerar um header com a chave pública, uma assinatura
   válida e uma adulterada.
2. **ESP32:** um sketch mínimo por algoritmo que só verifica a assinatura fixa
   (válida → aceita; adulterada → rejeita) e registra no serial
   `esp_get_minimum_free_heap_size()` e `uxTaskGetStackHighWaterMark(NULL)`.
   O objetivo é só confirmar que o sketch cabe e funciona; isso **não é
   coleta de desempenho**.
3. **Critério de corte:** se não compilar, ou estourar a memória, ou a pilha
   da loopTask, registrar o log e parar a integração do algoritmo.

Requisito para o passo 2: a placa conectada e o `arduino-cli`, extraído do
AppImage ou instalado à parte.

## Fontes consultadas

- Falcon, referência: https://falcon-sign.info/impl/falcon.h.html, https://falcon-sign.info/impl/vrfy.c.html, https://falcon-sign.info/impl/config.h.html, https://falcon-sign.info/impl/fpr.h.html
- Artigo ESP32/PQC: https://www.mdpi.com/2076-3417/16/12/5781
- EIP-8052 (especificação de verificação Falcon-512, formato padded 666 B): https://eips.ethereum.org/EIPS/eip-8052
- Python Falcon: https://pypi.org/project/falcon-python/, https://pypi.org/project/falcon-signature/, https://github.com/tprest/falcon.py
- XMSS referência: https://github.com/XMSS/xmss-reference
- XMSS ESP32: https://github.com/samettonyali29/sp800-208-xmss-esp32
- liboqs stateful: https://openquantumsafe.org/liboqs/api/sig_stfl, https://github.com/open-quantum-safe/liboqs-python
- wolfSSL XMSS: https://www.wolfssl.com/wolfclu-support-for-xmss-xmssmt/
