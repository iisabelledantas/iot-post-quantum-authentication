# Evidência do primeiro teste ponta a ponta autenticado

## Registro

- Estado: **concluído**.
- Build no ESP32: HMAC-SHA-256 pela API PSA Crypto do core Arduino-ESP32 4.0.0 (mesmo algoritmo do spike HMAC).
- Vetores fora do MQTT: HMAC-SHA-256, Ed25519 e ML-DSA-44 aceitaram 3/3 exemplos válidos e rejeitaram 3/3 payloads adulterados, cada mecanismo em uma execução separada.
- ML-DSA-44 repetido pelo usuário no `.venv` do projeto com `dilithium-py` 1.5.1; saída `TESTE PASSOU`.
- Os testes Ed25519 e ML-DSA-44 validam as bibliotecas Python offline; não afirmam que esses mecanismos foram integrados ao ESP32.

## Evidência offline

O usuário executou no `.venv` do projeto:

```powershell
\.venv\Scripts\python.exe emissor\verificar_exemplos.py --mecanismo ml-dsa-44
```

Saída: sequências 1–3 aceitas; payloads adulterados rejeitados; `TESTE PASSOU`.

## Resultado da execução física

- Tentativas iniciais antes de gravar o sketch atualizado responderam `formato-invalido`; uma tentativa posterior de `desligar 2` foi rejeitada porque a placa ainda esperava a sequência 1. Essas rodadas não contam como aprovação.
- Rodada limpa após gravar o sketch atualizado, broker `172.20.10.3`:
  - `ligar 1`: `{"resultado":"aceito","detalhe":"ligar","seq":1}` — `TESTE PASSOU`.
  - `mac-invalido 2`: `{"resultado":"rejeitado","detalhe":"autenticacao-invalida","seq":2}` — `TESTE PASSOU`.
  - `desligar 2`: `{"resultado":"aceito","detalhe":"desligar","seq":2}` — `TESTE PASSOU`.
- O Monitor Serial confirmou `[auth] autenticador HMAC invalido; comando rejeitado` para o MAC adulterado. A aceitação de `desligar 2` após a rejeição confirma que a sequência não foi consumida.
- O usuário confirmou que o LED acendeu com `ligar 1`, permaneceu ligado após a rejeição e apagou com `desligar 2`.
- Data: 2026-11-26.
- Broker: Mosquitto TLS em `172.20.10.3`.
- LED respondeu a `ligar` e `desligar`: confirmado pelo usuário.
- MAC inválido rejeitado sem acionar o LED: confirmado pelo usuário e pelo Monitor Serial.
- Confirmações MQTT: aceito seq. 1; rejeitado por autenticação seq. 2; aceito seq. 2.
- Monitor Serial: `[auth] autenticador HMAC invalido; comando rejeitado`.
