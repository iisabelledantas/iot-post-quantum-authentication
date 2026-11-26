"""
comando_teste_hmac.py — Gera UM comando HMAC legítimo, pronto para a
Larissa usar no primeiro teste de integração do firmware (verificador
HMAC-SHA-256, Fase 4/5 do roteiro).

Critério de conclusão da tarefa ("Preparar a matriz de validação e o
coletor"): "Fornecer um comando para o teste HMAC."

Este é o MESMO caso "hmac/legitimo" que já está na matriz de validação
(`matriz_validacao.py`) -- não é um comando novo ou diferente, só isolado
e salvo em um arquivo .bin separado + impresso como comando `mosquitto_pub`
pronto para copiar/colar, para facilitar o primeiro teste manual dela,
antes de rodar a matriz inteira de forma automatizada.

Pré-requisito: o segredo em `keys/hmac_segredo.bin` precisa ser o MESMO
que estiver gravado no firmware da placa (ver `keys/chaves_para_placa.h`,
array `HMAC_SEGREDO`) -- combinar com a Larissa por fora do MQTT/git, como
já registrado no README.
"""

from __future__ import annotations

from pathlib import Path

from matriz_firmware_hmac import DEVICE_ID_FIRMWARE, montar_casos_hmac

PASTA_DADOS = Path(__file__).parent / "dados"
CAMINHO_COMANDO = PASTA_DADOS / "comando_teste_hmac.json"


def main() -> None:
    caso_hmac_legitimo = montar_casos_hmac(sequencia_inicial=1)[0]

    PASTA_DADOS.mkdir(parents=True, exist_ok=True)
    CAMINHO_COMANDO.write_bytes(caso_hmac_legitimo.payload)

    print("Comando de teste HMAC-SHA-256 gerado.\n")
    print(f"  device_id  = {DEVICE_ID_FIRMWARE}")
    print(f"  operacao   = ligar (0x01)")
    print(f"  sequencia  = {caso_hmac_legitimo.sequencia}")
    print(f"  JSON       = {caso_hmac_legitimo.payload.decode('ascii')}")
    print(f"  tamanho    = {len(caso_hmac_legitimo.payload)} bytes")
    print(f"  salvo em   = {CAMINHO_COMANDO}")
    print()
    print("Resultado esperado no verificador do firmware: ACEITO (assinatura válida).")
    print()
    print("Comando pronto para a Larissa publicar (com o broker Mosquitto local rodando):\n")
    print("  python emissor/teste_mqtt_tls.py ligar 1 --host IP_DO_PC")
    print()
    print("O cliente acima aguarda e confere a confirmação MQTT/TLS do ESP32.")


if __name__ == "__main__":
    main()
