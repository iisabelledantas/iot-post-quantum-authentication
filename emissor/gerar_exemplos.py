"""
gerar_exemplos.py — Produz exemplos autenticados sobre os mesmos 9 bytes.

Critério de conclusão: "Produzir exemplos de HMAC, Ed25519 e ML-DSA-44
sobre os mesmos bytes." Este script:

  1. Monta alguns comandos de exemplo (protocolo.py).
  2. Para cada um, calcula o HMAC-SHA-256, a assinatura Ed25519 e a
     assinatura ML-DSA-44 — os TRÊS sobre exatamente os mesmos 9 bytes do
     payload canônico (Fase 5 do roteiro: "os campos autenticados são
     idênticos nos três mecanismos").
  3. Salva tudo em `dados/exemplos_autenticados.json`, para a Larissa usar
     como vetor de teste cruzado quando implementar os três verificadores
     no firmware (ela assina/autentica em Python aqui, confere se o
     ESP32 aceita a mesma assinatura/MAC sobre os mesmos bytes).

Depende de `keys/` já existir (rode `gerar_chaves.py` primeiro).

Uso:
    python3 gerar_exemplos.py
"""

from __future__ import annotations

import json
from pathlib import Path

from mecanismos import MECANISMOS, carregar_chave_privada
from protocolo import Comando, NOMES_OPERACAO, OPERACAO_DESLIGAR, OPERACAO_LIGAR

PASTA_CHAVES = Path(__file__).parent / "keys"
PASTA_DADOS = Path(__file__).parent / "dados"


def carregar_chaves() -> dict:
    def ler(nome: str) -> bytes:
        caminho = PASTA_CHAVES / nome
        if not caminho.exists():
            raise FileNotFoundError(
                f"{caminho} nao existe. Rode 'python3 gerar_chaves.py' primeiro."
            )
        return caminho.read_bytes()

    return {
        "hmac_segredo": ler("hmac_segredo.bin"),
        "ed25519_privada": ler("ed25519_privada.bin"),
        "ed25519_publica": ler("ed25519_publica.bin"),
        "mldsa44_privada": ler("mldsa44_privada.bin"),
        "mldsa44_publica": ler("mldsa44_publica.bin"),
    }


# As funcoes de assinatura em si agora vivem em mecanismos.py (reaproveitado
# tambem pelo emissor_autenticado.py), para nao ter duas copias da logica
# criptografica que possam divergir uma da outra com o tempo.
def assinar_hmac(segredo: bytes, payload: bytes) -> bytes:
    return MECANISMOS["hmac"].assinar(segredo, payload)


def assinar_ed25519(chave_privada_bytes: bytes, payload: bytes) -> bytes:
    return MECANISMOS["ed25519"].assinar(chave_privada_bytes, payload)


def assinar_mldsa44(chave_privada_bytes: bytes, payload: bytes) -> bytes:
    return MECANISMOS["mldsa44"].assinar(chave_privada_bytes, payload)


def main() -> None:
    PASTA_DADOS.mkdir(parents=True, exist_ok=True)
    chaves = carregar_chaves()

    # Comandos de exemplo: cobrem as duas operacoes e sequencias distintas,
    # sobre o mesmo device_id usado nos outros scripts deste repositorio.
    exemplos_comandos = [
        Comando(device_id=1, operacao=OPERACAO_LIGAR, sequencia=1),
        Comando(device_id=1, operacao=OPERACAO_DESLIGAR, sequencia=2),
        Comando(device_id=1, operacao=OPERACAO_LIGAR, sequencia=3),
    ]

    exemplos = []
    for comando in exemplos_comandos:
        payload = comando.empacotar()

        mac_hmac = assinar_hmac(chaves["hmac_segredo"], payload)
        sig_ed25519 = assinar_ed25519(chaves["ed25519_privada"], payload)
        sig_mldsa44 = assinar_mldsa44(chaves["mldsa44_privada"], payload)

        exemplos.append({
            "comando": {
                "device_id": comando.device_id,
                "operacao": comando.operacao,
                "operacao_nome": NOMES_OPERACAO[comando.operacao],
                "sequencia": comando.sequencia,
            },
            "payload_hex": payload.hex(),
            "payload_tamanho_bytes": len(payload),
            "hmac_sha256": {
                "mac_hex": mac_hmac.hex(),
                "mac_tamanho_bytes": len(mac_hmac),
            },
            "ed25519": {
                "assinatura_hex": sig_ed25519.hex(),
                "assinatura_tamanho_bytes": len(sig_ed25519),
                "chave_publica_hex": chaves["ed25519_publica"].hex(),
            },
            "mldsa44": {
                "assinatura_hex": sig_mldsa44.hex(),
                "assinatura_tamanho_bytes": len(sig_mldsa44),
                "chave_publica_hex": chaves["mldsa44_publica"].hex(),
            },
        })

    saida = {
        "observacao": (
            "Os tres mecanismos assinam/autenticam exatamente os mesmos "
            "'payload_hex' (9 bytes canonicos: device_id + operacao + "
            "sequencia). Use estes vetores para conferir, no firmware, se "
            "o verificador de cada mecanismo aceita a assinatura/MAC "
            "correspondente sobre o mesmo payload."
        ),
        "exemplos": exemplos,
    }

    caminho_saida = PASTA_DADOS / "exemplos_autenticados.json"
    caminho_saida.write_text(json.dumps(saida, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"{len(exemplos)} exemplo(s) autenticado(s) gerados em: {caminho_saida}")
    for ex in exemplos:
        print(
            f"  seq={ex['comando']['sequencia']:>2} "
            f"op={ex['comando']['operacao_nome']:<9} "
            f"payload={ex['payload_hex']} "
            f"hmac={ex['hmac_sha256']['mac_tamanho_bytes']}B "
            f"ed25519={ex['ed25519']['assinatura_tamanho_bytes']}B "
            f"mldsa44={ex['mldsa44']['assinatura_tamanho_bytes']}B"
        )


if __name__ == "__main__":
    main()
