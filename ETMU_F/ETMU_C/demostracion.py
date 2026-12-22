from grafo import *
from modelo import *
def fixture():
 w=dict(org='A',start='2025-01-01',finish='2025-01-31',cutoff='2025-01-31')
 g=dict(nodes=[],edges=[])
 def item(i,owner,**kw):
  return {**dict(id=i,owner=owner,first_day='2024-01-01',last_day='9999-12-31',known='2025-01-01',origin='catalog' if owner=='*' else 'local',source='ejemplo sintético',version='C1.1'),**kw}
 def node(i,owner,kind,**kw):g['nodes'].append(item(i,owner,type=kind,**kw))
 def edge(i,u,v,k,owner='A',**kw):g['edges'].append(item(i,owner,src=u,dst=v,rel=k,**kw))
 for name in ('A','B'):
  node(name,name,'Organization')
  node('host'+name,name,'Asset')
  edge('titular'+name,name,'host'+name,'OWNS',name)
  edge('presencia'+name,'host'+name,'vuln','HAS_VULNERABILITY',name)
 node('aislado','A','Asset');edge('ais','A','aislado','OWNS')
 node('baja','A','Asset');edge('caducada','A','baja','OWNS',last_day='2024-12-31')
 node('tardio','A','Asset',known='2025-02-02');edge('tardia','A','tardio','OWNS')
 node('futuro','A','Asset',first_day='2025-03-01');edge('luego','A','futuro','OWNS')
 node('vuln','*','Vulnerability');node('patron','*','AttackPattern')
 node('defensa','*','DefensiveTechnique');node('regla','A','DetectionRule')
 node('incidente','A','Incident');node('texto','*','Incident',origin='corpus')
 node('programa','A','Application');edge('ejecuta','hostA','programa','RUNS')
 edge('afecta','incidente','programa','AFFECTS')
 edge('mencion','texto','hostA','AFFECTS',origin='corpus')
 edge('atribucion','incidente','patron','USES_TTP')
 edge('enlace','patron','vuln','EXPLOITS','*')
 edge('hipotesis','vuln','patron','EXPLOITS','*',origin='heuristic')
 edge('control','defensa','vuln','MITIGATES','*')
 edge('control2','defensa','patron','MITIGATES','*')
 edge('deteccion','hostA','regla','DETECTED_BY')
 edge('ajena','hostA','hostB','HOSTS')
 edge('fuera','hostA','programa','HOSTS',known='2025-02-01')
 edge('paralela','hostA','programa','HOSTS')
 # Agregados artificiales vinculados a la organización A por el activo y la ventana.
 nums=dict(E1=18,E2=[13,10],E3=[12,10],E4=[5,100],E5=[90,100],E6=[2,100],E7=[75,100],E8=3,
  T1=.9,T2=.8,T3=.7,T4=.8,T5=.6,T6=.8,T7=.6,M1=.5,M2=.4,M3=.3,M4=.2,M5=.1,U1=.85,U2=30,U3=.1,U4=.7,U5=.6)
 g['nodes'][1]['facts']=[dict(metric=k,value=v,start=w['start'],finish=w['finish'],known=w['finish'],evidence='sintetica-'+k) for k,v in nums.items()]
 g['nodes'][3]['facts']=[dict(metric='T7',value=0,start=w['start'],finish=w['finish'],known=w['finish'],evidence='otra')]
 return g,w
def demo():
 g,w=fixture()
 result=sql(g,w);require(result==traversal(g,w),'Diferencia SQL')
 raw,lineage=observations(g,w,result)
 # Las dos constantes de escenario también son ficticias.
 calc=calcular(raw,'Finanzas',extra={'M6':.4,'M7':.5})
 return dict(tipo='Demostración sintética con agregados de prueba',A1=g,ventana=w,A2=result,
  procedencia={**lineage,'M6':'supuesto sintético 0.4','M7':'supuesto sintético 0.5'},
  A3={k:dict(valor=calc['normalizadas'][k],peso=calc['pesos'][k],
    estado='excluida sin denominador' if k=='E1' else 'imputada' if k in ('M6','M7') else 'observación simulada') for k in REG},
  A4={k:calc[k] for k in ['componentes','aportes','z','L','momios']})
if __name__=='__main__':
 import sys
 result=demo()
 if '--networkx' in sys.argv:networkx_profile(result['A1'],result['ventana'])
 out=Path('salida');out.mkdir(exist_ok=True)
 (out/'traza.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf8')
 print(result['A4'])
