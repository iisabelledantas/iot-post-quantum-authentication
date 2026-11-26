"""
emissor_autenticado.py — Emissor com autenticação selecionável por parâmetro.

Tarefa: "Adicionar autenticação ao emissor" (bloco 4). Critério de
conclusão: "Selecionar o mecanismo por parâmetro, autenticar e publicar.
Validar localmente que os três recebem os mesmos bytes."

Diferença para o `mqtt_emissor.py` da tarefa anterior: em vez de publicar
só os 9 bytes do comando, este monta o ENVELOPE autenticado (payload +
assinatura/MAC do mecanismo escolhido) e publica isso.

Uso:
    python3 emissor_autenticado.py --device-id 1 --operacao ligar --sequencia 1 --mecanismo hmac
    python3 emissor_autenticado.py --device-id 1 --operacao ligar --sequencia 1 --mecanismo ed25519
    python3 emissor_autenticado.py --device-id 1 --operacao ligar --sequencia 1 --mecanismo mldsa44

Pré-requisito: rodar `gerar_chaves.py` antes (precisa das chaves privadas
em keys/).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from mecanismos import MECANISMOS, autenticar
from mqtt_emissor import EmissorMQTT
from protocolo import Comando, OPERACAO_DESLIGAR, OPERACAO_LIGAR, empacotar_envelope

NOME_PARA_OPERACAO = {"ligar": OPERACAO_LIGAR, "desligar": OPERACAO_DESLIGAR}
PASTA_CHAVES = Path(__file__).parent / "keys"


def montar_envelope_autenticado(comando: Comando, nome_mecanismo: str, pasta_chaves: Path = PASTA_CHAVES) -> bytes:
    """Monta payload(9 bytes) + assinatura/MAC do mecanismo escolhido."""
    payload = comando.empacotar()
    assinatura = autenticar(nome_mecanismo, pasta_chaves, payload)
    return empacotar_envelope(comando, assinatura)


def main() -> None:
    ap = argparse.ArgumentParser(description="Publica um comando autenticado e aguarda a confirmacao.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--device-id", type=int, required=True)
    ap.add_argument("--operacao", choices=sorted(NOME_PARA_OPERACAO), required=True)
    ap.add_argument("--sequencia", type=int, required=True)
    ap.add_argument("--mecanismo", choices=sorted(MECANISMOS), required=True)
    ap.add_argument("--timeout", type=float, default=5.0)
    args = ap.parse_args()

    comando = Comando(
        device_id=args.device_id,
        operacao=NOME_PARA_OPERACAO[args.operacao],
        sequencia=args.sequencia,
    )
    envelope = montar_envelope_autenticado(comando, args.mecanismo)
    print(
        f"[emissor-autenticado] mecanismo={args.mecanismo} "
        f"payload={envelope[:9].hex()} (9 bytes) "
        f"assinatura={envelope[9:].hex()[:32]}{'...' if len(envelope) > 9 + 16 else ''} "
        f"({len(envelope) - 9} bytes) "
        f"envelope_total={len(envelope)} bytes"
    )

    emissor = EmissorMQTT(args.host, args.port, args.device_id, timeout_s=args.timeout)
    emissor.conectar()
    try:
        confirmacao, latencia_s = emissor.publicar_e_aguardar(comando, payload_bytes=envelope)
        if confirmacao is None:
            raise SystemExit(1)
    finally:
        emissor.desconectar()


if __name__ == "__main__":
    main()
