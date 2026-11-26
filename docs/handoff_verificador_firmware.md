# Handoff: verificação no firmware por mecanismo

## Contrato implementado no emissor e coletor

- Payload canônico assinado/MAC'd: 9 bytes `>IBI` (`device_id`, operação,
  sequência), definidos em `emissor/protocolo.py`.
- Cada rodada do PC registra `rodada_id`, `caso_id`, mecanismo, dispositivo,
  sequência, envio, confirmação ou timeout. A correlação inclui rodada,
  dispositivo e sequência; `caso_id` desambigua o replay, que reutiliza a
  sequência do caso legítimo.
- Confirmações genéricas usam `device_id`, `sequencia`, `status` e `motivo`.
  No sketch MQTT/TLS atual o device é fixo em 1 e o status expõe `seq`; o
  cliente associa a resposta ao único caso em voo e descarta sequência errada.

## Próxima parte

O coletor não implementa verificação criptográfica no ESP32. A etapa seguinte
é integrar um verificador por build para HMAC-SHA-256, Ed25519 e ML-DSA-44 e,
para cada mecanismo, verificar um comando legítimo antes de checar a sequência.
Atualize o contador somente depois de autenticidade e sequência serem aceitas.
Casos adulterados/chave não autorizada devem ser rejeitados sem mudar LED ou
contador; replay deve ser rejeitado pela sequência.

O teste PC `python emissor/matriz_validacao.py` monta os casos a partir dos
vetores versionados em `emissor/dados/exemplos_autenticados.json`; portanto,
não precisa de chaves privadas locais nem executa `gerar_chaves.py`. O teste
`python emissor/teste_coletor_simulado.py` valida o registro e a correlação
com eventos simulados. Ele não prova a resposta do ESP32. Para
Ed25519 e ML-DSA-44 ainda é necessário teste embarcado após integrar os
verificadores; HMAC já possui evidência ponta a ponta separada.
