"""Instrumentação compartilhada; não lê nem modifica material de chaves."""
import json
import platform
import subprocess
import threading
from datetime import datetime, timezone
from importlib.metadata import version, PackageNotFoundError

CAMPOS_TEMPOS = ['parsing_us','decodificacao_us','canonizacao_us','preparacao_us',
                 'criptografico_us','liberacao_us','processamento_ate_ack_us',
                 # Instrumentacao "recebimento-v1" (coleta sequencial complementar).
                 # recebimento_us: inicio de mqtt.loop() ate a entrada no callback
                 # (leitura TLS + decifragem + parsing MQTT). t_callback_us: relogio
                 # absoluto do ESP na entrada do callback. Os campos *_ant_us
                 # descrevem o comando ANTERIOR (print serial e publish das metricas
                 # so terminam depois que as metricas dele ja foram montadas).
                 # Firmwares anteriores nao enviam esses campos (colunas vazias).
                 'recebimento_us','t_callback_us','serial_ant_us',
                 'pub_metricas_ant_us','t_fim_ant_us']

class Inscricoes:
    def __init__(self, cliente, topicos):
        self.pronto = threading.Event()
        self.erro = None
        self.desconectado = False
        def conectar(c, u, flags, rc, props):
            if rc != 0:
                self.erro = str(rc)
                self.pronto.set()
                return
            resultado, _ = c.subscribe([(t, 0) for t in topicos])
            if resultado != 0:
                self.erro = str(resultado)
                self.pronto.set()
        def inscrito(c, u, mid, motivos, props):
            if len(motivos) != len(topicos) or any(m.is_failure for m in motivos):
                self.erro = 'SUBACK rejeitado'
            self.pronto.set()
        def desconectar(c, u, flags, rc, props):
            self.desconectado = True
        cliente.on_connect = conectar
        cliente.on_subscribe = inscrito
        cliente.on_disconnect = desconectar
    def aguardar(self):
        if not self.pronto.wait(15) or self.erro or self.desconectado:
            raise RuntimeError(f'Falha de conexão/inscrição MQTT: {self.erro}')
    def publicar(self, cliente, topico, payload):
        if self.desconectado or not cliente.is_connected():
            raise RuntimeError('Conexão MQTT interrompida; rodada inválida')
        info = cliente.publish(topico, payload, qos=0)
        if info.rc != 0:
            raise RuntimeError(f'Falha de publicação MQTT: {info.rc}')


def registrar_ambiente(csv_saida, args, indice_inicio=None, indice_fim=None):
    dependencias = {}
    for nome in ('paho-mqtt', 'cryptography', 'dilithium-py'):
        try:
            dependencias[nome] = version(nome)
        except PackageNotFoundError:
            dependencias[nome] = None
    try:
        commit = subprocess.check_output(['git','rev-parse','HEAD'], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        commit = None
    dados = dict(vars(args))
    dados.update(python=platform.python_version(), dependencias=dependencias,
                 commit_emissor=commit, registro_utc=datetime.now(timezone.utc).isoformat(),
                 indice_xmss_inicio=indice_inicio, indice_xmss_fim=indice_fim)
    csv_saida.parent.mkdir(parents=True, exist_ok=True)
    csv_saida.with_suffix('.ambiente.json').write_text(json.dumps(dados, indent=2, default=str), encoding='utf-8')


def argumentos_ambiente(ap):
    ap.add_argument('--sessao', required=True, help='Identificador comum às coletas')
    ap.add_argument('--rede', required=True, help='Identificador não secreto da rede')
    ap.add_argument('--versao-firmware', required=True, help='Revisão efetivamente gravada')
    ap.add_argument('--core-esp32', required=True)
    ap.add_argument('--bibliotecas-firmware', required=True)
    ap.add_argument('--id-chave', required=True, help='Identificador não secreto da geração de chave')
    ap.add_argument('--wifi-ps', required=True, choices=('none', 'min_modem'),
                    help='Modo efetivamente confirmado no serial do ESP32')
    ap.add_argument('--sha-hw-config', required=True, choices=('0', '1'),
                    help='CONFIG_MBEDTLS_HARDWARE_SHA conforme serial; nao comprova uso efetivo')
    ap.add_argument('--tipo-coleta', choices=('principal', 'diagnostico'), default='principal',
                    help='Distingue diagnosticos da coleta principal nos metadados')
