"""
teste_payload_canonico_multimecanismo.py — Valida, OFFLINE (sem MQTT, sem
placa), o critério central da Fase 5: "o payload canônico (9 bytes:
device_id + operação + sequência) é definido uma vez e usado de forma
idêntica pelos três mecanismos".

O que este teste confere:
  1. Os 9 bytes assinados são EXATAMENTE os mesmos para os três
     mecanismos, para o mesmo comando -- usando a MESMA função
     (`testar_verificador_mqtt.payload_canonico`) que monta o payload
     que de fato viaja no JSON publicado no MQTT.
  2. O comando JSON montado por `testar_verificador_mqtt.montar_payload_mqtt`
     para cada mecanismo é aceito pela verificação independente de
     `autenticacao.verify` -- ou seja, o que o emissor assina é
     exatamente o que uma verificação correta aceitaria.
  3. Um payload adulterado (um byte do comando alterado) é rejeitado
     pela verificação, para os três mecanismos.

Isso não prova que o ESP32 vai aceitar/rejeitar do mesmo jeito -- só o
teste com hardware real (`testar_verificador_mqtt.py`) prova isso. Mas
cobre, sem precisar de placa, o risco que a Fase 5 do roteiro cita
explicitamente: "é fácil, sem perceber, deixar um mecanismo autenticar
um campo a mais ou a menos que os outros".
"""

from __future__ import annotations

import json

from autenticacao import load_c_array, verify
from mecanismos import MECANISMOS
from testar_verificador_mqtt import montar_payload_mqtt, payload_canonico

MECANISMO_PARA_NOME_VERIFY = {
    "hmac": "hmac-sha256",
    "ed25519": "ed25519",
    "mldsa44": "ml-dsa-44",
}

CHAVE_PUBLICA_PARA_VERIFY = {
    "hmac": None,
    "ed25519": lambda: load_c_array("ED25519_CHAVE_PUBLICA"),
    "mldsa44": lambda: load_c_array("MLDSA44_CHAVE_PUBLICA"),
}


def main() -> None:
    acao, sequencia = "ligar", 777

    # --- 1) mesmo payload canonico para os tres ---
    canonico_esperado = payload_canonico(acao, sequencia)
    assert len(canonico_esperado) == 9
    print(f"Payload canônico (9 bytes), comum aos três mecanismos: {canonico_esperado.hex()}\n")

    for nome in sorted(MECANISMOS):
        payload_mqtt = montar_payload_mqtt(nome, acao, sequencia)
        comando = json.loads(payload_mqtt)
        mac = bytes.fromhex(comando["mac"])

        # --- 2) o que o emissor assinou bate com o verificador independente ---
        nome_verify = MECANISMO_PARA_NOME_VERIFY[nome]
        chave_publica = CHAVE_PUBLICA_PARA_VERIFY[nome]
        chave_publica = chave_publica() if chave_publica else None
        aceito = verify(nome_verify, canonico_esperado, mac, chave_publica)
        assert aceito, f"{nome}: verificação independente REJEITOU uma assinatura legítima"

        # --- 3) um payload adulterado deve ser rejeitado ---
        canonico_adulterado = bytearray(canonico_esperado)
        canonico_adulterado[0] ^= 0xFF  # mexe no device_id
        rejeitado = not verify(nome_verify, bytes(canonico_adulterado), mac, chave_publica)
        assert rejeitado, f"{nome}: verificação independente ACEITOU um payload adulterado"

        print(
            f"OK {nome:8} seq={sequencia}  mac={len(mac):>5} bytes  "
            f"json={len(payload_mqtt):>5} bytes  legitimo=aceito  adulterado=rejeitado"
        )

    print("\nTESTE PASSOU: payload canônico idêntico e assinaturas corretas nos três mecanismos.")


if __name__ == "__main__":
    main()
