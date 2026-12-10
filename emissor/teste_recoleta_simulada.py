"""Testes de instrumentação com MQTT simulado; nenhuma chave ou rede utilizada."""
import argparse
import csv
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import executar_rodada_metricas as met
import executar_experimento_acumulo as acu
import executar_matriz_ataques as mat
from matriz_ataques import CasoFirmware
from sessao_experimental import Inscricoes, CAMPOS_TEMPOS, registrar_ambiente

class Cliente:
    def __init__(self,*a,**kw): self.connected=True; self.i=0
    def tls_set(self,**kw): pass
    def connect(self,*a,**kw): pass
    def loop_start(self): self.on_connect(self,None,None,0,None)
    def subscribe(self,topics):
        self.on_subscribe(self,None,1,[SimpleNamespace(is_failure=False) for _ in topics],None)
        return 0,1
    def is_connected(self): return self.connected
    def loop_stop(self): pass
    def disconnect(self): self.connected=False
    def publish(self,topic,payload,qos=0):
        d=json.loads(payload); seq=d['seq']; self.i+=1
        for t,body in [(met.TOPICO_STATUS,dict(seq=seq,resultado=d.get('resultado','aceito'),detalhe=d.get('detalhe','ligar'))),(met.TOPICO_METRICAS,dict(seq=seq,tempo_verificacao_us=733,heap_min=100,pilha_pico=50,**dict.fromkeys(CAMPOS_TEMPOS,1)))]:
            self.on_message(self,None,SimpleNamespace(topic=t,payload=json.dumps(body).encode()))
        return SimpleNamespace(rc=0)

def payload(nome,seq): return json.dumps({'seq':seq}).encode()

class Teste(unittest.TestCase):
    def test_metricas(self):
        with tempfile.TemporaryDirectory() as td, patch.object(met.mqtt,'Client',Cliente), patch.object(met,'_payload_legitimo',payload):
            p=Path(td)/'m.csv'; linhas=met.executar('xmss','fake',8883,1,3,0,1,p)
            self.assertEqual(len(linhas),3); self.assertTrue(all(x['latencia_ms']>=0 for x in linhas)); self.assertTrue(all(x['ack_monotonic_s']<=x['metricas_monotonic_s'] for x in linhas)); self.assertIsNone(linhas[0]['intervalo_real_ms']); self.assertEqual(len(p.read_text().splitlines()),4)
    def test_acumulo(self):
        with patch.object(acu.mqtt,'Client',Cliente),patch.object(acu,'_payload_legitimo',payload):
            linhas,_=acu.executar('xmss','sequencia','fake',8883,1,3,0,0)
            self.assertEqual(len(linhas),3); self.assertEqual(acu.agregar(linhas)['sem_resposta'],0); self.assertTrue(all(x['criptografico_us']==1 for x in linhas))
    def test_matriz(self):
        casos=[]
        for nome,seq,r,d in [('legitimo',1,'aceito','ligar'),('adulterado',2,'rejeitado','autenticacao-invalida'),('chave_nao_autorizada',2,'rejeitado','autenticacao-invalida'),('replay',1,'rejeitado','sequencia-invalida')]:
            casos.append(CasoFirmware('xmss',nome,seq,json.dumps(dict(seq=seq,resultado=r,detalhe=d)).encode(),r,d))
        with tempfile.TemporaryDirectory() as td,patch.object(mat.mqtt,'Client',Cliente),patch.object(mat,'montar_casos',return_value=casos):
            self.assertTrue(mat.executar('xmss','fake',8883,1,1,Path(td)/'a.csv'))
    def test_desconexao(self):
        c=Cliente(); i=Inscricoes(c,['x']); c.loop_start(); i.aguardar(); i.desconectado=True
        with self.assertRaises(RuntimeError): i.publicar(c,'x',b'')
    def test_ambiente(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'a.csv'; registrar_ambiente(p,argparse.Namespace(sessao='teste'),2,5); d=json.loads(p.with_suffix('.ambiente.json').read_text()); self.assertEqual(d['indice_xmss_fim'],5); self.assertIn('dilithium-py',d['dependencias'])
if __name__=='__main__': unittest.main()
