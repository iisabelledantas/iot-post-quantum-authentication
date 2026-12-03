"""
refs_ctypes.py — wrappers ctypes sobre as implementações de referência em C
(terceiros/Falcon-impl-20211101 e terceiros/xmss-reference), compiladas por
build_libs_host.sh.

Motivo de usar ctypes em vez de um pacote Python: garantir que o emissor e o
verificador do ESP32 usam o MESMO código C e, portanto, o mesmo formato de
bytes de chave e assinatura (ver docs/viabilidade_falcon_xmss_etapa1.md).

Este módulo é a camada SEM ESTADO: `XMSS.assinar` só atualiza o índice na
memória. Nunca use com a chave XMSS provisionada na placa; para ela, use
`estado_xmss.assinar_persistindo` (grava o índice no disco antes de assinar).
Aqui só se assina diretamente com chaves descartáveis (testes, chave "não
autorizada" da matriz de ataques).
"""

from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
from pathlib import Path

PASTA_BUILD = Path(__file__).resolve().parent / "build"


def _carregar(nome: str) -> C.CDLL:
    caminho = PASTA_BUILD / nome
    if not caminho.exists():
        raise FileNotFoundError(f"{caminho} não existe. Rode ./build_libs_host.sh primeiro.")
    return C.CDLL(str(caminho))


# ---------------------------------------------------------------- Falcon --

FALCON_SIG_PADDED = 2  # falcon.h
FALCON_LOGN_512 = 9


class Falcon512:
    """Falcon-512 (logn=9), formato de assinatura PADDED (tamanho fixo)."""

    def __init__(self) -> None:
        lib = _carregar("libfalcon_host.so")
        self._lib = lib
        for nome in ("tam_falcon_pubkey", "tam_falcon_privkey", "tam_falcon_sig_padded",
                     "tam_falcon_tmp_keygen", "tam_falcon_tmp_signdyn", "tam_falcon_tmp_verify"):
            getattr(lib, nome).argtypes = [C.c_uint]
            getattr(lib, nome).restype = C.c_size_t
        lib.tam_falcon_shake256_ctx.argtypes = []
        lib.tam_falcon_shake256_ctx.restype = C.c_size_t

        n = FALCON_LOGN_512
        self.tam_pk = lib.tam_falcon_pubkey(n)
        self.tam_sk = lib.tam_falcon_privkey(n)
        self.tam_sig = lib.tam_falcon_sig_padded(n)
        self.tam_tmp_verify = lib.tam_falcon_tmp_verify(n)
        self._tam_tmp_keygen = lib.tam_falcon_tmp_keygen(n)
        self._tam_tmp_sign = lib.tam_falcon_tmp_signdyn(n)
        self._tam_ctx = lib.tam_falcon_shake256_ctx()

        lib.shake256_init_prng_from_system.argtypes = [C.c_void_p]
        lib.shake256_init_prng_from_system.restype = C.c_int
        lib.falcon_keygen_make.argtypes = [C.c_void_p, C.c_uint, C.c_void_p, C.c_size_t,
                                           C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
        lib.falcon_keygen_make.restype = C.c_int
        lib.falcon_sign_dyn.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(C.c_size_t), C.c_int,
                                        C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t,
                                        C.c_void_p, C.c_size_t]
        lib.falcon_sign_dyn.restype = C.c_int
        lib.falcon_verify.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_void_p, C.c_size_t,
                                      C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
        lib.falcon_verify.restype = C.c_int

    def _rng(self) -> C.Array:
        ctx = C.create_string_buffer(self._tam_ctx)
        r = self._lib.shake256_init_prng_from_system(ctx)
        if r != 0:
            raise RuntimeError(f"shake256_init_prng_from_system falhou ({r})")
        return ctx

    def gerar_chaves(self) -> tuple[bytes, bytes]:
        """Retorna (chave_privada, chave_publica)."""
        sk = C.create_string_buffer(self.tam_sk)
        pk = C.create_string_buffer(self.tam_pk)
        tmp = C.create_string_buffer(self._tam_tmp_keygen)
        r = self._lib.falcon_keygen_make(self._rng(), FALCON_LOGN_512, sk, self.tam_sk,
                                         pk, self.tam_pk, tmp, self._tam_tmp_keygen)
        if r != 0:
            raise RuntimeError(f"falcon_keygen_make falhou ({r})")
        return sk.raw, pk.raw

    def assinar(self, sk: bytes, msg: bytes) -> bytes:
        sig = C.create_string_buffer(self.tam_sig)
        tam = C.c_size_t(self.tam_sig)
        tmp = C.create_string_buffer(self._tam_tmp_sign)
        r = self._lib.falcon_sign_dyn(self._rng(), sig, C.byref(tam), FALCON_SIG_PADDED,
                                      sk, len(sk), msg, len(msg), tmp, self._tam_tmp_sign)
        if r != 0:
            raise RuntimeError(f"falcon_sign_dyn falhou ({r})")
        if tam.value != self.tam_sig:
            raise RuntimeError(f"assinatura PADDED com {tam.value} B, esperado {self.tam_sig}")
        return sig.raw

    def verificar(self, pk: bytes, msg: bytes, sig: bytes) -> int:
        """0 = válida; negativo = código FALCON_ERR_* (falcon.h)."""
        tmp = C.create_string_buffer(self.tam_tmp_verify)
        return self._lib.falcon_verify(sig, len(sig), FALCON_SIG_PADDED, pk, len(pk),
                                       msg, len(msg), tmp, self.tam_tmp_verify)


# ------------------------------------------------------------------ XMSS --

XMSS_OID_LEN = 4  # params.h


@dataclass
class TamanhosXMSS:
    sig: int
    pk: int  # sem OID
    sk: int  # sem OID
    total_assinaturas: int


class XMSS:
    """XMSS de árvore única (xmss-reference, núcleo xmss_core.c)."""

    def __init__(self, nome_parametro: str = "XMSS-SHA2_10_256") -> None:
        lib = _carregar("libxmss_host.so")
        self._lib = lib
        self.nome = nome_parametro

        lib.xmss_str_to_oid.argtypes = [C.POINTER(C.c_uint32), C.c_char_p]
        lib.xmss_str_to_oid.restype = C.c_int
        lib.tam_xmss.argtypes = [C.c_uint32] + [C.POINTER(C.c_ulonglong)] * 4
        lib.tam_xmss.restype = C.c_int
        lib.xmss_keypair.argtypes = [C.c_void_p, C.c_void_p, C.c_uint32]
        lib.xmss_keypair.restype = C.c_int
        lib.xmss_sign.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(C.c_ulonglong),
                                  C.c_void_p, C.c_ulonglong]
        lib.xmss_sign.restype = C.c_int
        lib.xmss_sign_open.argtypes = [C.c_void_p, C.POINTER(C.c_ulonglong),
                                       C.c_void_p, C.c_ulonglong, C.c_void_p]
        lib.xmss_sign_open.restype = C.c_int

        oid = C.c_uint32()
        if lib.xmss_str_to_oid(C.byref(oid), nome_parametro.encode()) != 0:
            raise ValueError(f"parâmetro XMSS desconhecido: {nome_parametro}")
        self.oid = oid.value
        v = [C.c_ulonglong() for _ in range(4)]
        if lib.tam_xmss(self.oid, *(C.byref(x) for x in v)) != 0:
            raise RuntimeError("xmss_parse_oid falhou")
        self.tam = TamanhosXMSS(*(int(x.value) for x in v))

    def gerar_chaves(self) -> tuple[bytearray, bytes]:
        """Retorna (chave_privada_com_oid, chave_publica_com_oid).

        A chave privada contém o índice da próxima assinatura (4 bytes após o
        OID) e é MUTÁVEL: xmss_sign a atualiza em memória.
        """
        pk = C.create_string_buffer(XMSS_OID_LEN + self.tam.pk)
        sk = C.create_string_buffer(XMSS_OID_LEN + self.tam.sk)
        r = self._lib.xmss_keypair(pk, sk, self.oid)
        if r != 0:
            raise RuntimeError(f"xmss_keypair falhou ({r})")
        return bytearray(sk.raw), pk.raw

    @staticmethod
    def indice(sk: bytearray) -> int:
        """Índice da PRÓXIMA assinatura (index_bytes=4 para XMSS de árvore única)."""
        return int.from_bytes(sk[XMSS_OID_LEN:XMSS_OID_LEN + 4], "big")

    def assinar(self, sk: bytearray, msg: bytes) -> bytes:
        """Assinatura destacada (sig_bytes). Atualiza `sk` in-place (índice+1).

        Sem persistência: quem chamar é responsável por nunca reutilizar uma
        cópia antiga de `sk`. Para a chave provisionada na placa, use
        estado_xmss.assinar_persistindo.
        """
        buf_sk = (C.c_ubyte * len(sk)).from_buffer(sk)
        sm = C.create_string_buffer(self.tam.sig + len(msg))
        smlen = C.c_ulonglong()
        r = self._lib.xmss_sign(buf_sk, sm, C.byref(smlen), msg, len(msg))
        if r != 0:
            raise RuntimeError(f"xmss_sign falhou ({r})")
        if smlen.value != self.tam.sig + len(msg):
            raise RuntimeError(f"smlen inesperado: {smlen.value}")
        return sm.raw[: self.tam.sig]

    def verificar(self, pk: bytes, msg: bytes, sig: bytes) -> int:
        """0 = válida; diferente de 0 = inválida (xmss_sign_open)."""
        sm = sig + msg
        m = C.create_string_buffer(len(sm))
        mlen = C.c_ulonglong()
        return self._lib.xmss_sign_open(m, C.byref(mlen), sm, len(sm), pk)
