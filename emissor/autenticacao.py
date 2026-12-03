"""Autenticadores dos exemplos do protocolo, sem dependência de MQTT."""

from __future__ import annotations

import hashlib
import hmac
import re
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parent.parent
KEY_HEADER = ROOT / "emissor" / "keys" / "chaves_para_placa.h"
EXAMPLES_FILE = ROOT / "emissor" / "dados" / "exemplos_autenticados.json"
MECHANISMS = ("hmac-sha256", "ed25519", "ml-dsa-44", "falcon-512", "xmss-sha2_10_256")


def payload_canonico(device_id: int, operacao: int, sequencia: int) -> bytes:
    return struct.pack(">IBI", device_id, operacao, sequencia)


def assinar_hmac(payload: bytes) -> bytes:
    return hmac.new(load_c_array("HMAC_SEGREDO"), payload, hashlib.sha256).digest()


def load_c_array(name: str, header: Path = KEY_HEADER) -> bytes:
    text = header.read_text(encoding="utf-8")
    match = re.search(rf"\b{name}\s*\[[^]]+\]\s*=\s*\{{(.*?)\}}", text, re.S)
    if match is None:
        raise ValueError(f"array {name} não encontrado em {header}")
    values = re.findall(r"0x([0-9a-fA-F]{2})", match.group(1))
    if not values:
        raise ValueError(f"array {name} está vazio em {header}")
    return bytes(int(value, 16) for value in values)


def verify(mechanism: str, payload: bytes, authenticator: bytes,
           public_key: bytes | None = None) -> bool:
    """Retorna False para qualquer mensagem/autenticador inválido."""
    if mechanism == "hmac-sha256":
        key = load_c_array("HMAC_SEGREDO")
        expected = hmac.new(key, payload, hashlib.sha256).digest()
        return hmac.compare_digest(expected, authenticator)
    if mechanism == "ed25519":
        if public_key is None:
            raise ValueError("Ed25519 requer chave pública")
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            Ed25519PublicKey.from_public_bytes(public_key).verify(authenticator, payload)
            return True
        except ImportError:
            raise
        except (InvalidSignature, ValueError):
            return False
    if mechanism == "ml-dsa-44":
        if public_key is None:
            raise ValueError("ML-DSA-44 requer chave pública")
        try:
            from dilithium_py.ml_dsa import ML_DSA_44

            return bool(ML_DSA_44.verify(public_key, payload, authenticator))
        except ImportError:
            raise
        except (ValueError, TypeError):
            return False
    # Falcon-512 e XMSS: verificação no host com a MESMA referência C do ESP32
    # (não é uma implementação independente, ao contrário de Ed25519/ML-DSA).
    if mechanism == "falcon-512":
        if public_key is None:
            raise ValueError("Falcon-512 requer chave pública")
        from refs_c.refs_ctypes import Falcon512

        return Falcon512().verificar(public_key, payload, authenticator) == 0
    if mechanism == "xmss-sha2_10_256":
        if public_key is None:
            raise ValueError("XMSS requer chave pública")
        from refs_c.refs_ctypes import XMSS

        return XMSS("XMSS-SHA2_10_256").verificar(public_key, payload, authenticator) == 0
    raise ValueError(f"mecanismo desconhecido: {mechanism}")
