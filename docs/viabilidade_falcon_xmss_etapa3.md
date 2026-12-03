# Viabilidade técnica Falcon-512 / XMSS — Etapa 3: decisão por algoritmo

> **Status do escopo:** aguardando validação do professor. Esta decisão é
> de **viabilidade técnica** (compila, cabe e decide corretamente no ESP32).
> Não é resultado de desempenho, e nenhuma medição comparável foi feita.

Data: 2026-12-02. Evidências: [etapa 1](viabilidade_falcon_xmss_etapa1.md),
[etapa 2](viabilidade_falcon_xmss_etapa2.md) e `docs/evidencias/`.

## Falcon-512: **VIÁVEL** para a verificação no ESP32

| Critério | Evidência |
|---|---|
| Biblioteca com licença compatível | Referência Pornin (MIT), `terceiros/Falcon-impl-20211101`, NIST KAT ok no host |
| Emissor gera assinaturas no formato do verificador | Mesmo código C via ctypes; padded de 666 B, pk de 897 B (medidos) |
| Compila para o ESP32 (core 3.3.11) | Sim, sem erros nem avisos |
| Roda no ESP32 e decide corretamente | 7/7 rodadas com 4/4 casos (válido aceito; payload adulterado, assinatura adulterada e chave não autorizada rejeitados) |
| Cabe na memória | Sem panic nem reset; queda pequena no `stack_hwm` (spike) |

**Ressalvas:**
- A assinatura no ESP32 **não** foi avaliada e não é necessária: quem assina é o emissor.
- O tamanho da mensagem MQTT (666 B → 1332 caracteres hex) está entre o Ed25519 e o ML-DSA-44 e é suportado pelo cálculo atual de `limites_mensagem.h`, mas isso ainda não foi testado no fluxo MQTT.

## XMSS-SHA2_10_256: **PARCIALMENTE VIÁVEL**

**Viável quanto à verificação:**

| Critério | Evidência |
|---|---|
| Biblioteca com licença compatível | xmss-reference (CC0), autotestes ok no host |
| Emissor gera assinaturas no formato do verificador | Mesmo código C via ctypes; assinatura de 2500 B, pk de 68 B (medidos) |
| Compila para o ESP32 (core 3.3.11) | Sim, com um único patch (SHA-2 via mbedTLS) |
| Roda no ESP32 e decide corretamente | 6/6 rodadas com 4/4 casos |
| Cabe na memória | Sem panic nem reset no spike |

**Por que "parcialmente":** dois requisitos do XMSS ainda **não foram
demonstrados**, e um deles é o que define o mecanismo:

1. **Estado do emissor.** Hoje o índice só avança na memória (`refs_ctypes.py`
   não persiste nada; as chaves do spike são descartáveis). Ainda não existe
   a garantia de nunca reutilizar um índice depois de reiniciar o emissor.
   Isso é **trabalho da etapa 4**, não um bloqueio técnico conhecido.
2. **Folga de pilha no firmware integrado.** A verificação consumiu cerca de
   2,85 KB de pilha no spike. No firmware MQTT, a folga observada na Sprint 2
   era de ~4,86 KB. Deve caber, mas **apertado** (inferido). Se não couber,
   a mitigação é aumentar a pilha da loopTask.

Também: uma chave de altura 10 permite 1024 assinaturas, e uma coleta no
formato da Sprint 2 usa ~454 (inferido pela contagem dos CSVs). A cada duas
coletas é preciso gerar outra chave e regravar a chave pública no ESP32.

## O que falta para a etapa 4 (só após aprovação do novo escopo)

- [ ] Professor valida o novo escopo (Falcon-512 e XMSS como mecanismos de assinatura).
- [ ] Falcon-512: integrar `MECANISMO_FALCON512` ao firmware e ao emissor (payload canônico, rejeições, confirmação).
- [ ] XMSS: persistir o índice no emissor (gravar antes de liberar a assinatura, com `fsync` e substituição atômica) e testar reinício do emissor sem reutilização de índice.
- [ ] XMSS: integrar `MECANISMO_XMSS` e verificar o `pilha_pico` real no callback MQTT.
- [ ] Rodar a matriz válido / adulterado / repetido / chave não autorizada antes de qualquer medição de desempenho (etapa 5).
