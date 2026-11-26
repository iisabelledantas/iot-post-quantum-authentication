from __future__ import annotations

import argparse
import json

from autenticacao import EXAMPLES_FILE, MECHANISMS, verify


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verifica exemplos criptográficos sem MQTT; escolha um mecanismo por execução/build."
    )
    parser.add_argument("--mecanismo", choices=MECHANISMS, required=True)
    args = parser.parse_args()

    try:
        exemplos = json.loads(EXAMPLES_FILE.read_text(encoding="utf-8"))["exemplos"]
        positivos = negativos = 0
        for item in exemplos:
            payload = bytes.fromhex(item["payload_hex"])
            if args.mecanismo == "hmac-sha256":
                dados = item["hmac_sha256"]
                autenticador = bytes.fromhex(dados["mac_hex"])
                chave = None
            elif args.mecanismo == "ed25519":
                dados = item["ed25519"]
                autenticador = bytes.fromhex(dados["assinatura_hex"])
                chave = bytes.fromhex(dados["chave_publica_hex"])
            else:
                dados = item["mldsa44"]
                autenticador = bytes.fromhex(dados["assinatura_hex"])
                chave = bytes.fromhex(dados["chave_publica_hex"])

            ok_valido = verify(args.mecanismo, payload, autenticador, chave)
            payload_adulterado = payload[:-1] + bytes([payload[-1] ^ 1])
            ok_adulterado = verify(args.mecanismo, payload_adulterado, autenticador, chave)
            print(
                f"seq={item['comando']['sequencia']}: "
                f"valido={'aceito' if ok_valido else 'REJEITADO'}; "
                f"payload adulterado={'rejeitado' if not ok_adulterado else 'ACEITO'}"
            )
            positivos += int(ok_valido)
            negativos += int(not ok_adulterado)

        total = len(exemplos)
        passou = total > 0 and positivos == total and negativos == total
        print(f"RESULTADO {args.mecanismo}: válidos {positivos}/{total}; inválidos rejeitados {negativos}/{total}")
        print("TESTE PASSOU" if passou else "TESTE FALHOU")
        return 0 if passou else 1
    except ImportError as error:
        parser.exit(2, f"Dependência do mecanismo ausente: {error}. Instale emissor/requirements.txt.\n")
    except (OSError, KeyError, ValueError) as error:
        parser.exit(2, f"Não foi possível verificar os exemplos: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
