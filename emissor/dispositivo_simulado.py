"""
dispositivo_simulado.py — "Fake ESP32" para testar o emissor sem hardware.

Esta é exatamente a peça que o critério de conclusão da tarefa pede:
"Testar publicação e confirmação com cliente simulado". Ele assina
`comandos/<device_id>`, decodifica o payload de 9 bytes (protocolo.py) e
publica de volta uma confirmação em `status/<device_id>` — sem nenhuma
verificação de autenticidade (isso ainda não existe nesta tarefa; quando
os verificadores da Larissa estiverem prontos, este script deixa de ser
necessário e o ESP32 de verdade assume o papel dele).

Rode este script em um terminal e `mqtt_emissor.py` em outro (ou use o
`teste_fim_a_fim.py`, que faz os dois automaticamente em um só processo).

Uso:
    python3 dispositivo_simulado.py --device-id 1
"""

from __future__ import annotations

import argparse

import paho.mqtt.client as mqtt

from protocolo import Comando, Confirmacao, STATUS_EXECUTADO, topico_comandos, topico_status


class DispositivoSimulado:
    def __init__(self, host: str, port: int, device_id: int):
        self.host = host
        self.port = port
        self.device_id = device_id
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"dispositivo-sim-{device_id}")
        self.client.on_connect = self._ao_conectar
        self.client.on_message = self._ao_receber_comando

    def _ao_conectar(self, client, userdata, flags, reason_code, properties):
        if reason_code != 0:
            raise RuntimeError(f"falha ao conectar ao broker: {reason_code}")
        topico = topico_comandos(self.device_id)
        client.subscribe(topico, qos=0)
        print(f"[dispositivo-simulado] conectado e inscrito em {topico}")

    def _ao_receber_comando(self, client, userdata, msg):
        try:
            # desempacotar_prefixo: a partir da tarefa "Adicionar autenticacao
            # ao emissor", a mensagem pode vir maior que 9 bytes (payload +
            # assinatura/MAC do mecanismo escolhido). Este dispositivo
            # simulado NAO verifica autenticidade (isso é Fase 4/5 do
            # firmware real, responsabilidade da Larissa) — só decodifica o
            # comando em si, ignorando os bytes extras, para continuar
            # servindo de teste de publicação+confirmação independente do
            # mecanismo usado.
            comando = Comando.desempacotar_prefixo(msg.payload)
            if len(msg.payload) > 9:
                print(
                    f"[dispositivo-simulado] (ignorando {len(msg.payload) - 9} bytes de "
                    f"assinatura/MAC — este simulador nao verifica autenticidade)"
                )
        except Exception as exc:  # noqa: BLE001
            print(f"[dispositivo-simulado] payload malformado, ignorando: {exc}")
            return

        if comando.device_id != self.device_id:
            return

        print(f"[dispositivo-simulado] comando recebido: {comando}")

        # Sem verificacao de autenticidade nesta tarefa (ver docstring do
        # modulo) — aceita e "executa" qualquer comando bem formado.
        confirmacao = Confirmacao(
            device_id=comando.device_id,
            sequencia=comando.sequencia,
            status=STATUS_EXECUTADO,
        )
        topico_resposta = topico_status(comando.device_id)
        client.publish(topico_resposta, confirmacao.empacotar_json(), qos=0)
        print(f"[dispositivo-simulado] confirmacao publicada em {topico_resposta}: {confirmacao}")

    def rodar_para_sempre(self) -> None:
        self.client.connect(self.host, self.port, keepalive=30)
        self.client.loop_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description="Simula o ESP32 para testar o emissor sem hardware.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--device-id", type=int, required=True)
    args = ap.parse_args()

    dispositivo = DispositivoSimulado(args.host, args.port, args.device_id)
    print("[dispositivo-simulado] aguardando comandos (Ctrl+C para sair)...")
    dispositivo.rodar_para_sempre()


if __name__ == "__main__":
    main()
