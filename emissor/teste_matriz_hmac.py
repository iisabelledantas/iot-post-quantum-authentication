"""
teste_matriz_hmac.py — Checagem OFFLINE dos casos da matriz HMAC (sem broker, sem placa).

Confere só o que dá para provar no PC: que cada payload tem o formato que o
firmware aceita (JSON compacto, <= 128 B) e que o HMAC de cada caso é
válido/inválido como o cenário pretende, recalculando de forma independente.
NÃO afirma nada sobre o comportamento da placa — isso é o que
`executar_matriz_hmac.py` mede.
"""

import json

from autenticacao import verify
from matriz_firmware_hmac import canonico, montar_casos_hmac

LIMITE_FIRMWARE = 128  # TAMANHO_MAX_COMANDO (HMAC) em limites_mensagem.h


def main() -> None:
    casos = montar_casos_hmac(1)
    assert [c.cenario for c in casos] == ["legitimo", "adulterado", "chave_nao_autorizada", "replay"]
    esperado_valido = {"legitimo": True, "adulterado": False, "chave_nao_autorizada": False, "replay": True}
    for c in casos:
        assert len(c.payload) <= LIMITE_FIRMWARE, (c.cenario, len(c.payload))
        d = json.loads(c.payload)
        assert set(d) == {"acao", "seq", "mac"} and len(d["mac"]) == 64
        # Verifica como o firmware: HMAC sobre (acao, seq) EFETIVAMENTE enviados.
        valido = verify("hmac-sha256", canonico(d["acao"], d["seq"]), bytes.fromhex(d["mac"]))
        assert valido == esperado_valido[c.cenario], (c.cenario, valido)
        print(f"OK {c.cenario:22} seq={c.sequencia} {len(c.payload)} B  hmac_valido={valido}  -> {c.resultado_esperado}/{c.detalhe_esperado}")
    assert casos[3].payload == casos[0].payload, "replay deve reenviar os mesmos bytes"
    assert casos[1].sequencia == casos[2].sequencia == casos[0].sequencia + 1
    print("\nTESTE OFFLINE PASSOU (formato + validade do HMAC por cenário).")


if __name__ == "__main__":
    main()
