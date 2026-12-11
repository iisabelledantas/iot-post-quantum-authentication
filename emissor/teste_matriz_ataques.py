"""
teste_matriz_ataques.py — Checagem OFFLINE dos casos da matriz de ataques
(mecanismo x 4 cenários), sem broker, sem placa.

Confere só o que dá para provar no PC: que cada payload tem o formato que o
firmware aceita e que a verificação independente (`autenticacao.verify`)
aceita/rejeita cada MAC ou assinatura exatamente como o cenário pretende.
NÃO afirma nada sobre o comportamento real da placa (ordem de checagem,
anti-replay em RAM, bugs de
integração) -- isso é o que `executar_matriz_ataques.py` mede, rodando
contra o ESP32 de verdade.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from autenticacao import load_c_array, verify
from matriz_ataques import CENARIOS, canonico, montar_casos

PASTA_CHAVES = Path(__file__).parent / "keys"
LIMITE_FIRMWARE_HMAC = 128  # TAMANHO_MAX_COMANDO (HMAC) em limites_mensagem.h

NOME_VERIFY = {"hmac": "hmac-sha256", "ed25519": "ed25519", "mldsa44": "ml-dsa-44",
               "falcon512": "falcon-512", "xmss": "xmss-sha2_10_256"}
CHAVE_PUBLICA = {
    "hmac": lambda: None,
    "ed25519": lambda: load_c_array("ED25519_CHAVE_PUBLICA"),
    "mldsa44": lambda: load_c_array("MLDSA44_CHAVE_PUBLICA"),
    "falcon512": lambda: load_c_array("FALCON512_CHAVE_PUBLICA"),
    "xmss": lambda: load_c_array("XMSS_CHAVE_PUBLICA"),
}
# Espelha limites_mensagem.h: JSON_SOBRECARGA_MAX + 2*AUTENTICADOR_BYTES + FOLGA_JSON.
BYTES_AUTENTICADOR = {"hmac": 32, "ed25519": 64, "mldsa44": 2420, "falcon512": 666, "xmss": 2500}


def limite_firmware(nome_mecanismo: str) -> int:
    return 45 + 2 * BYTES_AUTENTICADOR[nome_mecanismo] + 19
ESPERADO_VALIDO = {
    "legitimo": True,
    "adulterado": False,
    "chave_nao_autorizada": False,
    "replay": True,  # a assinatura do replay É válida -- quem rejeita é o anti-replay, não a cripto
}


def checar_mecanismo(nome_mecanismo: str) -> None:
    casos = montar_casos(nome_mecanismo, 1, PASTA_CHAVES)
    assert [c.cenario for c in casos] == list(CENARIOS)

    nome_verify = NOME_VERIFY[nome_mecanismo]
    chave_publica = CHAVE_PUBLICA[nome_mecanismo]()

    for c in casos:
        d = json.loads(c.payload)
        assert set(d) == {"acao", "seq", "mac"}
        mac = bytes.fromhex(d["mac"])
        # Verifica como o firmware faria: MAC/assinatura sobre (acao, seq)
        # EFETIVAMENTE enviados no JSON (não sobre o que foi originalmente
        # assinado -- é exatamente essa diferença que o cenário "adulterado"
        # explora).
        valido = verify(nome_verify, canonico(d["acao"], d["seq"]), mac, chave_publica)
        assert valido == ESPERADO_VALIDO[c.cenario], (nome_mecanismo, c.cenario, valido)
        print(
            f"OK {nome_mecanismo:8} {c.cenario:22} seq={c.sequencia} "
            f"{len(c.payload):>5} B  assinatura_valida={valido!s:5}  "
            f"-> {c.resultado_esperado}/{c.detalhe_esperado}"
        )

    if nome_mecanismo == "hmac":
        for c in casos:
            assert len(c.payload) <= LIMITE_FIRMWARE_HMAC, (c.cenario, len(c.payload))
    for c in casos:
        assert len(c.payload) <= limite_firmware(nome_mecanismo), (
            nome_mecanismo, c.cenario, len(c.payload), limite_firmware(nome_mecanismo))

    assert casos[3].payload == casos[0].payload, "replay deve reenviar os mesmos bytes do legitimo"
    assert casos[1].sequencia == casos[2].sequencia == casos[0].sequencia + 1
    assert casos[3].sequencia == casos[0].sequencia


def main() -> None:
    # Padrão: todos os mecanismos sem estado. O XMSS só roda se pedido
    # explicitamente (`python3 teste_matriz_ataques.py xmss`), porque cada
    # execução consome 2 índices da chave XMSS REAL em keys/.
    pedidos = sys.argv[1:] or ["hmac", "ed25519", "mldsa44", "falcon512"]
    desconhecidos = sorted(set(pedidos) - set(NOME_VERIFY))
    if desconhecidos:
        raise SystemExit(f"mecanismos desconhecidos: {desconhecidos}")
    for nome_mecanismo in pedidos:
        checar_mecanismo(nome_mecanismo)
        print()
    print(f"TESTE OFFLINE PASSOU (formato + validade criptográfica, {len(pedidos)} mecanismos x 4 cenários: "
          f"{', '.join(pedidos)}).")
    print("Isso NÃO confirma o comportamento da placa real -- rode executar_matriz_ataques.py para isso.")


if __name__ == "__main__":
    main()
