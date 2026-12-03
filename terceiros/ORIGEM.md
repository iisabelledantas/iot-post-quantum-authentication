# Código de terceiros (cópias não modificadas)

| Pasta | Origem | Versão | Integridade | Licença |
|---|---|---|---|---|
| `Falcon-impl-20211101/` | https://falcon-sign.info/Falcon-impl-20211101.zip (Thomas Pornin / Falcon Project) | README: "Version: 2020-09-30"; zip de 2021-11-01 | sha256 do zip: `d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595` | MIT (cabeçalho de cada arquivo) |
| `xmss-reference/` | https://github.com/XMSS/xmss-reference | commit `171ccbd26f098542a67eb5d2b128281c80bd71a6` (2021-03-16) | commit git acima | CC0 1.0 (`LICENSE`) |

Baixadas em 2026-12-02. Os arquivos desta pasta **não foram alterados**.

## Onde as cópias foram modificadas

A cópia usada no ESP32 fica dentro do sketch (o Arduino só compila fontes
da pasta do sketch), em `firmware/esp32_autenticador_mqtt/src/`, com patches
mínimos, cada um marcado no código com o comentário `PATCH (projeto ...)`:

- `src/falcon/config.h`: acrescenta `#define FALCON_FPEMU 1`.
- `src/xmss/hash.c`: no ESP32 usa `mbedtls_sha256`/`mbedtls_sha512` no lugar de `<openssl/sha.h>`.
- `src/xmss/randombytes_esp32.c`: novo arquivo que substitui `randombytes.c` (que usa `/dev/urandom`).

No PC, o emissor compila direto desta pasta, sem patches (`emissor/refs_c/build_libs_host.sh`).

Arquivos desta pasta que nenhum build usa (`Makefile`, `README`, `test_falcon.c`,
`speed.c`, `test/`, `ui/`, `xmss_core_fast.c`) foram mantidos de propósito: a
pasta é a cópia íntegra do original, conferível pelo hash/commit acima, e os
autotestes abaixo dependem deles.

## Autotestes originais rodados no host (2026-12-02, gcc 13.3)

- Falcon `test_falcon` (`make CC=gcc LD=gcc`): todos os testes concluídos, incluindo `Test NIST KAT (512)` e `(1024)`.
- xmss-reference `test/oid`, `test/xmss_determinism` e `test/xmss`: todos passaram (`smlen as expected [2532]` = 2500 B de assinatura + 32 B de mensagem).
