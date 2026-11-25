# Notas sobre o spike de ML-DSA-44

## Por que este sketch está incompleto de propósito

Diferente dos spikes de HMAC-SHA-256 (mbedtls) e Ed25519 (libsodium), não
há, até onde esta pesquisa confirmou, uma API publicamente documentada e
verificada da biblioteca Arduino candidata `mldsa-esp32`. Preencher os
nomes de função sem confirmar seria inventar compatibilidade — por isso o
`.ino` desta pasta tem `// TODO` exatamente nos três pontos (keygen, sign,
verify) que você precisa completar depois de abrir o cabeçalho real da
biblioteca.

## Roteiro para fechar este spike

1. Instale a biblioteca `mldsa` pelo Library Manager do Arduino (ou baixe
   manualmente o repositório do autor) e **abra o(s) arquivo(s) `.h`**
   dentro da pasta `src/` dela.
2. Anote aqui, nesta mesma nota, os nomes reais das funções de keygen,
   sign e verify, e os nomes dos parâmetros esperados.
3. Ajuste o `.ino` com as chamadas reais.
4. Compile para o ESP32 clássico (board "ESP32 Dev Module" ou
   equivalente). Se der erro de arquitetura/instrução não suportada, é um
   sinal de que a biblioteca pode ter sido pensada para outra variante do
   ESP32 (S3/C3) — documente isso e siga para o Plano B.
5. Rode o sketch e confira se os tamanhos de chave pública (1.312 bytes) e
   assinatura (2.420 bytes) batem com o que a FIPS 204 define para
   ML-DSA-44.
6. Valide a assinatura/verificação contra uma implementação de referência
   independente (ex.: `liboqs-python` rodando no PC), assinando a mesma
   mensagem fixa dos dois lados e comparando os tamanhos (comparar os
   bytes exatos da assinatura não é possível para esquemas com
   aleatoriedade na assinatura, mas o tamanho e a aceitação mútua sim).

## Plano B — PQClean como fallback

Se a biblioteca Arduino não se mostrar viável (não compila, resultados
incorretos, ou uso de memória incompatível com o ESP32 clássico), o
caminho alternativo, validado por um estudo acadêmico que rodou Dilithium
em uma placa ESP32 WROOM-32 (mesma placa deste projeto, Xtensa LX6, 520 KB
RAM) é compilar a implementação de referência em C do PQClean para
Dilithium/ML-DSA diretamente dentro do projeto:

1. Baixe os arquivos-fonte do PQClean referentes ao ML-DSA-44 (antigo
   `dilithium2`/nível 2, que corresponde ao ML-DSA-44 na nomenclatura da
   FIPS 204).
2. Adicione esses arquivos `.c`/`.h` como fontes do sketch (no Arduino IDE,
   colocando-os na mesma pasta do `.ino`; no PlatformIO, em `lib/` ou
   `src/`).
3. Escreva um wrapper fino (`mldsa_wrapper.h`/`.cpp`) que chama as funções
   do PQClean (o nome exato varia conforme a versão baixada do PQClean —
   confira o arquivo `api.h` dela para `crypto_sign_keypair`,
   `crypto_sign`, `crypto_sign_open` ou equivalentes) e expõe uma
   interface única (`bool verificar(...)`) para o restante do firmware,
   igual à interface dos outros dois verificadores (Fase 3 do roteiro).
4. Se a RAM for insuficiente com a implementação "dinâmica" padrão do
   PQClean, o mesmo estudo descreve uma variante "estática" (a matriz
   intermediária do algoritmo pré-computada e armazenada em flash em vez
   de recalculada em RAM a cada operação) como forma de reduzir o uso de
   heap — isso é uma otimização a considerar apenas se o heap se mostrar
   insuficiente no teste simples.

Qualquer que seja o caminho escolhido (biblioteca Arduino ou PQClean), o
resultado final deve satisfazer a mesma interface usada pelos outros dois
mecanismos, para que a Fase 3 (estrutura de módulos do firmware) não
precise ser refeita.
