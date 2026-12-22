"""A1 y A2. Proyección temporal con aristas tipadas y separación de espacios."""
from modelo import BASE,require
import sqlite3,json
from datetime import date
LOCAL='Asset Account Application Service Process Zone LogSource DetectionRule Observation Incident'.split()
SHARED='Vulnerability Weakness AttackPattern Control DefensiveTechnique Indicator'.split()
RULES={}
def rule(label,level,src,dst):
 RULES[label]=(level,src.split(),dst.split())
rule('OWNS',0,'Organization','Asset Account Application Service Zone LogSource DetectionRule')
rule('OPERATES',0,'Organization','Asset Application Service Zone LogSource DetectionRule')
rule('HAS_PROCESS',0,'Organization','Process')
rule('HOSTS',1,'Asset Zone','Asset Application Service')
rule('RUNS',1,'Asset','Application Service')
rule('HAS_ACCOUNT',1,'Asset Service Application','Account')
rule('DEPENDS_ON',1,'Service Process Application','Service Asset Application')
rule('HAS_VULNERABILITY',2,'Application Asset Service','Vulnerability')
rule('AFFECTS',2,'Vulnerability Incident','Asset Application Service')
rule('OBSERVED_IN',2,'Observation Incident Indicator','Asset Application Service LogSource Account')
rule('DETECTED_BY',2,'Observation Incident AttackPattern Asset','DetectionRule LogSource')
rule('USES_TTP',3,'Incident Observation','AttackPattern')
rule('EXPLOITS',3,'AttackPattern','Vulnerability')
rule('MITIGATES',3,'Control DefensiveTechnique','AttackPattern Vulnerability')
def legacy(rel,u,v,verified=False):
 # La marca verified requiere una revisión externa con referencia independiente.
 if rel in ('MITIGATED_BY','mitigates','MITIGATES') and verified:
  if u in RULES['MITIGATES'][1] and v in RULES['MITIGATES'][2]:return 'MITIGATES',False
  if rel=='MITIGATED_BY' and v in RULES['MITIGATES'][1] and u in RULES['MITIGATES'][2]:return 'MITIGATES',True
 if rel=='EXPLOITS' and (u,v)==('AttackPattern','Vulnerability') and verified:return rel,False
 return None
def iso(s):
 require(date.fromisoformat(s).isoformat()==s,'Fecha ISO requerida');return s
def prepare(G,w):
 start,end,cut=[iso(w[k]) for k in ('start','finish','cutoff')]
 require(start<=end and w['org']!='*','Ventana inválida')
 nodes={};edges={};excluded=[]
 def common(r):
  require(all(r.get(k) for k in ('id','source','version','owner','origin','first_day','last_day','known')),'Sin procedencia o vigencia explícita')
  require(iso(r['first_day'])<=iso(r['last_day']),'Vigencia imposible');iso(r['known'])
 for r in G['nodes']:
  common(r);i=r['id'];require(i not in nodes,'Nodo duplicado')
  if r['origin'] not in ('local','catalog'):excluded.append(i);continue
  if r['type'] in SHARED:require(r['owner']=='*' and r['origin']=='catalog','Catálogo sin verificar')
  else:
   require(r['type'] in LOCAL+['Organization'] and r['origin']=='local' and r['owner']!='*','Tipo local inválido')
   if r['type']=='Organization':require(r['owner']==i,'Organización distinta')
  nodes[i]=r
 for r in G['edges']:
  common(r);i=r['id'];require(i not in edges,'Arista duplicada')
  u,v=nodes.get(r['src']),nodes.get(r['dst'])
  if not u or not v or r['origin'] not in ('local','catalog') or r['rel'] not in RULES:
   excluded.append(i);continue
  level,left,right=RULES[r['rel']]
  owners={q['owner'] for q in [u,v]}-{'*'}
  if u['type'] not in left or v['type'] not in right or len(owners)>1 or r['owner']!=next(iter(owners),'*') or r['origin']!=('local' if owners else 'catalog'):
   excluded.append(i);continue
  lo=max(z['first_day'] for z in [u,v,r]);hi=min(z['last_day'] for z in [u,v,r])
  if lo>hi:excluded.append(i);continue
  edges[i]={**r,'first_day':lo,'last_day':hi,'layer':level}
 return nodes,edges,excluded
def sql(G,w):
 N,R,ex=prepare(G,w)
 db=sqlite3.connect(':memory:')
 try:
  for tab,rows,attrs in [('nodes',N,'id owner first_day last_day known origin'),('edges',R,'id owner first_day last_day known origin src dst layer')]:
   fields=attrs.split()
   db.execute('CREATE TABLE '+tab+'('+','.join(fields)+')')
   db.executemany('INSERT INTO '+tab+' VALUES ('+','.join('?'*len(fields))+')',([r[k] for k in fields] for r in rows.values()))
  return list(db.execute((BASE/'perfil.sql').read_text('utf8'),w))
 finally:db.close()
def traversal(G,w):
 N,R,_=prepare(G,w)
 def ok(r):return r['owner'] in ('*',w['org']) and r['known']<=w['cutoff'] and r['first_day']<=w['finish'] and r['last_day']>=w['start']
 active={i for i,r in N.items() if ok(r)}
 allowed=[r for r in R.values() if ok(r) and {r['src'],r['dst']}<=active]
 seen={r['dst'] for r in allowed if r['layer']==0 and r['src']==w['org']}
 for layer in (1,2,3):
  step=set()
  for r in allowed:
   if r['layer']!=layer:continue
   if r['src'] in seen:step.add(r['dst'])
   if layer>1 and r['dst'] in seen:step.add(r['src'])
  seen.update(step)
 return sorted([('V',i) for i in seen]+[('E',r['id']) for r in allowed if r['layer'] and {r['src'],r['dst']}<=seen])
def networkx_profile(G,w):
 import networkx as nx
 graph=nx.MultiDiGraph()
 for n in G['nodes']:graph.add_node(n['id'],**n)
 for e in G['edges']:graph.add_edge(e['src'],e['dst'],key=e['id'],**e)
 data={'nodes':[a for i,a in graph.nodes(data=True)],'edges':[a for u,v,k,a in graph.edges(data=True,keys=True)]}
 result=traversal(data,w)
 require(result==sql(G,w),'Difieren las proyecciones')
 return result
def observations(G,w,profile):
 # Atributos agregados vinculados al nodo local y a la ventana completa.
 keep={i for kind,i in profile if kind=='V'};raw={};sources={}
 for n in G['nodes']:
  if n['id'] not in keep or n['owner']!=w['org']:continue
  for record in n.get('facts',[]):
   if record['start']!=w['start'] or record['finish']!=w['finish'] or iso(record['known'])>w['cutoff']:continue
   k=record['metric'];require(k not in raw and record.get('evidence'),'Métrica duplicada o sin soporte')
   raw[k]=record['value'];sources[k]=[n['id'],record['evidence'],record['known']]
 return raw,sources
