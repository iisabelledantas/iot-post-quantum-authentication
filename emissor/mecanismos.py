"""
mecanismos.py — Lógica de assinatura/MAC compartilhada pelos mecanismos
(HMAC-SHA-256, Ed25519, ML-DSA-44, Falcon-512 e XMSS).

Centraliza aqui o que antes estava duplicado dentro de `gerar_exemplos.py`,
para que o emissor autenticado (`emissor_autenticado.py`) e a geração de
exemplos (`gerar_exemplos.py`) usem exatamente o mesmo código de
assinatura — evita o risco de os dois caminhos divergirem sutilmente.

Cada mecanismo expõe:
  - `carregar_chave_privada(pasta_chaves)`  -> bytes (chave usada para assinar/MAC)
  - `assinar(chave_privada, payload)`       -> bytes (MAC ou assinatura)
  - `TAMANHO_ASSINATURA`                    -> int (bytes esperados)

e o dicionário `MECANISMOS` reúne os mecanismos por nome, para selecionar
por parâmetro (`--mecanismo hmac|ed25519|mldsa44|falcon512|xmss`).

Para assinar com a chave provisionada na placa, prefira `autenticar()`: é o
único caminho que funciona para o XMSS (assinatura com estado).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_44


@dataclass(frozen=True)
class Mecanismo:
    nome: str
    arquivo_chave_privada: str
    tamanho_assinatura: int
    assinar: Callable[[bytes, bytes], bytes]  # (chave_privada, payload) -> assinatura/MAC
    # True para assinaturas com estado (XMSS). Nesse caso `assinar` só serve
    # para chaves DESCARTÁVEIS (ex.: chave não autorizada da matriz); a chave
    # provisionada na placa só é usada via `autenticar()`, que persiste o
    # índice antes de assinar (estado_xmss.py).
    com_estado: bool = False


def _assinar_hmac(chave_privada: bytes, payload: bytes) -> bytes:
    return hmac.new(chave_privada, payload, hashlib.sha256).digest()


def _assinar_ed25519(chave_privada: bytes, payload: bytes) -> bytes:
    sk = Ed25519PrivateKey.from_private_bytes(chave_privada)
    return sk.sign(payload)


def _assinar_mldsa44(chave_privada: bytes, payload: bytes) -> bytes:
    return ML_DSA_44.sign(chave_privada, payload)


# Falcon-512 e XMSS usam as implementações de referência em C (terceiros/)
# via ctypes -- o MESMO código que o ESP32 verifica. Import tardio: quem só
# usa HMAC/Ed25519/ML-DSA-44 não precisa ter compilado refs_c/build/.
def _assinar_falcon512(chave_privada: bytes, payload: bytes) -> bytes:
    from refs_c.refs_ctypes import Falcon512

    return Falcon512().assinar(chave_privada, payload)


def _assinar_xmss_descartavel(chave_privada: bytes, payload: bytes) -> bytes:
    """Só para chaves XMSS descartáveis: o índice atualizado é jogado fora."""
    from estado_xmss import NOME_PARAMETRO
    from refs_c.refs_ctypes import XMSS

    return XMSS(NOME_PARAMETRO).assinar(bytearray(chave_privada), payload)


MECANISMOS: dict[str, Mecanismo] = {
    "hmac": Mecanismo(
        nome="hmac",
        arquivo_chave_privada="hmac_segredo.bin",
        tamanho_assinatura=32,
        assinar=_assinar_hmac,
    ),
    "ed25519": Mecanismo(
        nome="ed25519",
        arquivo_chave_privada="ed25519_privada.bin",
        tamanho_assinatura=64,
        assinar=_assinar_ed25519,
    ),
    "mldsa44": Mecanismo(
        nome="mldsa44",
        arquivo_chave_privada="mldsa44_privada.bin",
        tamanho_assinatura=2420,
        assinar=_assinar_mldsa44,
    ),
    "falcon512": Mecanismo(
        nome="falcon512",
        arquivo_chave_privada="falcon512_privada.bin",
        tamanho_assinatura=666,  # formato PADDED (tamanho fixo)
        assinar=_assinar_falcon512,
    ),
    "xmss": Mecanismo(
        nome="xmss",
        arquivo_chave_privada="xmss_privada.bin",
        tamanho_assinatura=2500,  # XMSS-SHA2_10_256
        assinar=_assinar_xmss_descartavel,
        com_estado=True,
    ),
}


def carregar_chave_privada(pasta_chaves: Path, mecanismo: Mecanismo) -> bytes:
    if mecanismo.com_estado:
        # Ler os bytes da chave XMSS e assinar com eles reutilizaria o índice
        # gravado no disco. Falha alto em vez de assinar errado.
        raise RuntimeError(
            f"{mecanismo.nome} tem estado: use mecanismos.autenticar(), que "
            "persiste o índice antes de assinar"
        )
    caminho = pasta_chaves / mecanismo.arquivo_chave_privada
    if not caminho.exists():
        raise FileNotFoundError(
            f"{caminho} nao existe. Rode 'python3 gerar_chaves.py' primeiro."
        )
    return caminho.read_bytes()


def autenticar(nome_mecanismo: str, pasta_chaves: Path, payload: bytes) -> bytes:
    """Carrega a chave do mecanismo pedido e retorna a assinatura/MAC sobre `payload`."""
    if nome_mecanismo not in MECANISMOS:
        raise ValueError(
            f"mecanismo desconhecido: {nome_mecanismo!r} (opcoes: {sorted(MECANISMOS)})"
        )
    mecanismo = MECANISMOS[nome_mecanismo]
    if mecanismo.com_estado:
        from estado_xmss import assinar_persistindo

        caminho = pasta_chaves / mecanismo.arquivo_chave_privada
        if not caminho.exists():
            raise FileNotFoundError(
                f"{caminho} nao existe. Rode 'python3 gerar_chaves_falcon_xmss.py' primeiro."
            )
        assinatura = assinar_persistindo(caminho, payload)
    else:
        chave = carregar_chave_privada(pasta_chaves, mecanismo)
        assinatura = mecanismo.assinar(chave, payload)
    if len(assinatura) != mecanismo.tamanho_assinatura:
        raise RuntimeError(
            f"{nome_mecanismo}: assinatura com tamanho inesperado "
            f"({len(assinatura)}, esperado {mecanismo.tamanho_assinatura})"
        )
    return assinatura
