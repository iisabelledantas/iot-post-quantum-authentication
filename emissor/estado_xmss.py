"""
estado_xmss.py — Assinatura XMSS com o índice persistido no disco do emissor.

XMSS é uma assinatura COM ESTADO: cada índice (folha) da árvore só pode
assinar UMA mensagem. Reutilizar um índice com mensagens diferentes permite
forjar assinaturas. No xmss-reference o índice fica dentro da chave privada
e `xmss_sign` só o incrementa em memória. Este módulo garante, no emissor,
que nenhum índice seja reutilizado, inclusive depois de reiniciar o processo
ou de uma queda no meio da assinatura.

Protocolo de cada assinatura (`assinar_persistindo`):
  1. trava exclusiva (flock) em `<chave>.lock`: dois processos do emissor
     nunca leem o mesmo índice ao mesmo tempo;
  2. lê a chave do disco; o índice i é o da PRÓXIMA assinatura;
  3. confere no diário (`xmss_indices_usados.log`) que i é maior que todo
     índice já reservado para esta chave. Isso detecta uma chave restaurada
     de backup (rollback), e a assinatura é recusada;
  4. WRITE-AHEAD: grava a chave com índice i+1 (arquivo temporário + fsync +
     os.replace + fsync do diretório) e registra i no diário (append + fsync);
  5. só então assina com o índice i, em memória, e devolve a assinatura.

Se o processo cair entre 4 e 5, o índice i é perdido (nunca usado), mas
nunca reutilizado. Perder índices só reduz o total de assinaturas da chave.

Limitações conhecidas (escopo acadêmico):
  - a chave privada fica em arquivo comum (permissão 0600), sem cifragem nem
    HSM. A SP 800-208 exige módulo de hardware para produção;
  - o diário e a trava são locais: protegem contra reinício e concorrência na
    MESMA máquina, não contra a chave ser copiada para outra máquina.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from refs_c.refs_ctypes import XMSS, XMSS_OID_LEN

NOME_PARAMETRO = "XMSS-SHA2_10_256"
NOME_DIARIO = "xmss_indices_usados.log"
BYTES_INDICE = 4  # XMSS de árvore única: index_bytes = 4


class ErroEstadoXMSS(RuntimeError):
    """Estado da chave XMSS inconsistente: a assinatura foi recusada."""


class ChaveXMSSEsgotada(ErroEstadoXMSS):
    """Todos os índices da chave já foram usados ou reservados."""


@dataclass(frozen=True)
class StatusChave:
    proximo_indice: int
    total: int  # 2^h folhas da árvore
    impressao_digital: str  # sha256(root || PUB_SEED), igual para pk e sk

    @property
    def utilizaveis(self) -> int:
        # O xmss-reference apaga a chave em memória ANTES de assinar com o
        # último índice (2^h - 1), e essa assinatura sai inválida (índice
        # 0xFFFFFFFF, sementes zeradas; ver xmssmt_core_sign em
        # terceiros/xmss-reference/xmss_core.c). Por isso a última folha
        # nunca é usada: 2^h - 1 assinaturas por chave (1023 para h=10).
        return self.total - 1

    @property
    def restantes(self) -> int:
        return max(0, self.utilizaveis - self.proximo_indice)


_xmss: XMSS | None = None


def _alg() -> XMSS:
    global _xmss
    if _xmss is None:
        _xmss = XMSS(NOME_PARAMETRO)
    return _xmss


def _impressao_digital_sk(sk: bytes) -> str:
    # Formato do xmss-reference: OID || idx || SK_SEED || SK_PRF || root || PUB_SEED.
    # Os últimos 2n bytes (root || PUB_SEED) são exatamente a pk sem o OID.
    n = 32
    return hashlib.sha256(bytes(sk[-2 * n:])).hexdigest()[:16]


def impressao_digital_pk(pk: bytes) -> str:
    return hashlib.sha256(bytes(pk[XMSS_OID_LEN:])).hexdigest()[:16]


def _indice(sk: bytes) -> int:
    return int.from_bytes(sk[XMSS_OID_LEN:XMSS_OID_LEN + BYTES_INDICE], "big")


def _com_indice(sk: bytes, indice: int) -> bytearray:
    novo = bytearray(sk)
    novo[XMSS_OID_LEN:XMSS_OID_LEN + BYTES_INDICE] = indice.to_bytes(BYTES_INDICE, "big")
    return novo


def _fsync_diretorio(pasta: Path) -> None:
    fd = os.open(pasta, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _gravar_atomico(caminho: Path, dados: bytes) -> None:
    temporario = caminho.with_name(caminho.name + ".tmp")
    fd = os.open(temporario, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, dados)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporario, caminho)
    _fsync_diretorio(caminho.parent)


@contextmanager
def _trava(caminho_chave: Path) -> Iterator[None]:
    caminho_trava = caminho_chave.with_name(caminho_chave.name + ".lock")
    fd = os.open(caminho_trava, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _caminho_diario(caminho_chave: Path) -> Path:
    return caminho_chave.with_name(NOME_DIARIO)


def maior_indice_reservado(caminho_chave: Path, impressao: str) -> int | None:
    """Maior índice já reservado no diário para a chave com esta impressão digital."""
    diario = _caminho_diario(caminho_chave)
    if not diario.exists():
        return None
    maior: int | None = None
    for linha in diario.read_text(encoding="utf-8").splitlines():
        if not linha or linha.startswith("#"):
            continue
        campos = linha.split("\t")
        if len(campos) < 3 or campos[2] != impressao:
            continue
        indice = int(campos[0])
        maior = indice if maior is None else max(maior, indice)
    return maior


def _registrar_no_diario(caminho_chave: Path, indice: int, impressao: str, msg: bytes) -> None:
    diario = _caminho_diario(caminho_chave)
    novo = not diario.exists()
    linha = (f"{indice}\t{datetime.now(timezone.utc).isoformat()}\t{impressao}\t"
             f"{hashlib.sha256(msg).hexdigest()}\n")
    fd = os.open(diario, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        if novo:
            os.write(fd, b"# indice\tdata_utc\timpressao_digital_chave\tsha256_mensagem\n")
        os.write(fd, linha.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    if novo:
        _fsync_diretorio(diario.parent)


def _ler_chave(caminho_chave: Path) -> bytes:
    alg = _alg()
    sk = caminho_chave.read_bytes()
    esperado = XMSS_OID_LEN + alg.tam.sk
    if len(sk) != esperado:
        raise ErroEstadoXMSS(f"{caminho_chave}: {len(sk)} B, esperado {esperado} ({NOME_PARAMETRO})")
    if int.from_bytes(sk[:XMSS_OID_LEN], "big") != alg.oid:
        raise ErroEstadoXMSS(f"{caminho_chave}: OID diferente de {NOME_PARAMETRO}")
    return sk


def status(caminho_chave: Path) -> StatusChave:
    sk = _ler_chave(caminho_chave)
    return StatusChave(_indice(sk), _alg().tam.total_assinaturas, _impressao_digital_sk(sk))


def assinar_persistindo(
    caminho_chave: Path,
    msg: bytes,
    _apos_reservar: Callable[[], None] | None = None,
) -> bytes:
    """Assina `msg` com o próximo índice da chave em disco, sem jamais reutilizá-lo.

    `_apos_reservar` existe só para os testes de queda: é chamado depois do
    write-ahead e antes de assinar.
    """
    alg = _alg()
    with _trava(caminho_chave):
        sk = _ler_chave(caminho_chave)
        indice = _indice(sk)
        impressao = _impressao_digital_sk(sk)
        utilizaveis = alg.tam.total_assinaturas - 1  # ver StatusChave.utilizaveis

        if indice >= utilizaveis:
            raise ChaveXMSSEsgotada(
                f"chave XMSS esgotada ({utilizaveis} índices usados ou reservados; a última "
                "folha não é usada por limitação do xmss-reference). Gere outra chave com "
                "gerar_chaves_falcon_xmss.py --somente xmss --forcar e regrave o firmware."
            )
        reservado = maior_indice_reservado(caminho_chave, impressao)
        if reservado is not None and indice <= reservado:
            raise ErroEstadoXMSS(
                f"índice {indice} na chave em disco, mas o diário já reservou até {reservado}: "
                "a chave parece ter sido restaurada de uma cópia antiga. Assinatura RECUSADA."
            )

        # Write-ahead: o disco passa a dizer i+1 ANTES de existir assinatura com i.
        _gravar_atomico(caminho_chave, bytes(_com_indice(sk, indice + 1)))
        _registrar_no_diario(caminho_chave, indice, impressao, msg)
        if _apos_reservar is not None:
            _apos_reservar()

        sk_memoria = bytearray(sk)
        assinatura = alg.assinar(sk_memoria, msg)

    indice_assinatura = int.from_bytes(assinatura[:BYTES_INDICE], "big")
    if indice_assinatura != indice:
        raise ErroEstadoXMSS(f"assinatura saiu com índice {indice_assinatura}, esperado {indice}")
    return assinatura


def gerar_par(caminho_privada: Path, caminho_publica: Path) -> StatusChave:
    """Gera um par XMSS novo. Não sobrescreve: quem chama decide (ver gerar_chaves_falcon_xmss.py)."""
    sk, pk = _alg().gerar_chaves()
    antigo_umask = os.umask(0o077)
    try:
        _gravar_atomico(caminho_privada, bytes(sk))
        _gravar_atomico(caminho_publica, pk)
    finally:
        os.umask(antigo_umask)
    if impressao_digital_pk(pk) != _impressao_digital_sk(sk):
        raise ErroEstadoXMSS("pk e sk gerados não correspondem")
    return status(caminho_privada)
