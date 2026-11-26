"""
mecanismos.py — Lógica de assinatura/MAC compartilhada pelos três mecanismos.

Centraliza aqui o que antes estava duplicado dentro de `gerar_exemplos.py`,
para que o emissor autenticado (`emissor_autenticado.py`) e a geração de
exemplos (`gerar_exemplos.py`) usem exatamente o mesmo código de
assinatura — evita o risco de os dois caminhos divergirem sutilmente.

Cada mecanismo expõe:
  - `carregar_chave_privada(pasta_chaves)`  -> bytes (chave usada para assinar/MAC)
  - `assinar(chave_privada, payload)`       -> bytes (MAC ou assinatura)
  - `TAMANHO_ASSINATURA`                    -> int (bytes esperados)

e o dicionário `MECANISMOS` reúne os três por nome, para selecionar por
parâmetro (`--mecanismo hmac|ed25519|mldsa44`).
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


def _assinar_hmac(chave_privada: bytes, payload: bytes) -> bytes:
    return hmac.new(chave_privada, payload, hashlib.sha256).digest()


def _assinar_ed25519(chave_privada: bytes, payload: bytes) -> bytes:
    sk = Ed25519PrivateKey.from_private_bytes(chave_privada)
    return sk.sign(payload)


def _assinar_mldsa44(chave_privada: bytes, payload: bytes) -> bytes:
    return ML_DSA_44.sign(chave_privada, payload)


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
}


def carregar_chave_privada(pasta_chaves: Path, mecanismo: Mecanismo) -> bytes:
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
    chave = carregar_chave_privada(pasta_chaves, mecanismo)
    assinatura = mecanismo.assinar(chave, payload)
    if len(assinatura) != mecanismo.tamanho_assinatura:
        raise RuntimeError(
            f"{nome_mecanismo}: assinatura com tamanho inesperado "
            f"({len(assinatura)}, esperado {mecanismo.tamanho_assinatura})"
        )
    return assinatura
