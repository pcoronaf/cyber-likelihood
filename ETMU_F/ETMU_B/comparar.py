"""Comparación que no depende del número asignado a cada grupo."""
from replica import *
def get(p):return json.loads(p.read_text(encoding='utf8'))
def canon(l):
 table={}
 return np.array([table.setdefault(x,len(table)) for x in l],dtype='<i4')
def ari(x,y):
 m=np.zeros((int(x.max())+1,int(y.max())+1),dtype=np.int64)
 np.add.at(m,(x,y),1)
 def comb(n):return float(np.sum(n*(n-1)//2))
 a,b=comb(m.sum(0)),comb(m.sum(1))
 e=a*b/comb(len(x))
 return (comb(m)-e)/(.5*(a+b)-e)
def compare(A,B,dst):
 assert not dst.exists()
 m,n=[get(x/'entrada.json') for x in [A,B]]
 h1=m.pop('archivo');h2=n.pop('archivo')
 assert m==n and sha(A/'retencion.csv')==sha(B/'retencion.csv')
 assert get(A/'fin.json')==get(B/'fin.json')
 assert sha(A/'svd.npy')==sha(B/'svd.npy')
 for f in ('svd.json','grupos.json'):
  assert (A/f).is_file() and (B/f).is_file()
 p,q=[get(x/'grupos.json') for x in [A,B]]
 assert len(p)==len(q)==7
 assert all(get(x/'svd.json')==get(A/'svd.json') for x in (A,B))
 checks={}
 for key,v in p.items():
  w=q[key]
  a,b=[canon(np.load(x/(key+'.npy'))) for x in [A,B]]
  assert np.array_equal(a,b) and len(a)==m['n']
  assert sorted(v["grupos"],key=lambda x:x['grupo'])==sorted(w["grupos"],key=lambda x:x['grupo'])
  assert sum(g['n'] for g in v['grupos'])==m['n']
  for s in range(5):
   f=f'muestra_{key}_{s}.npy';assert sha(A/f)==sha(B/f)
  delta=max(abs(l-r) for l,r in zip([v['silueta']]+v['submuestras'],[w['silueta']]+w['submuestras']))
  assert delta<=1e-10 and abs(v['inercia']-w['inercia'])<=1e-8
  checks[key]=dict(particion_sha256=digest(a.tobytes()),discrepancias=int(sum(a!=b)),diferencia_silueta=delta,
   diferencia_inercia=abs(v['inercia']-w['inercia']),silueta=v['silueta'],inercia=v['inercia'])
 sensitivity={str(k):ari(np.load(A/f'd75_k{k}.npy'),np.load(A/f'd150_k{k}.npy')) for k in (6,12)}
 dst.mkdir(parents=True)
 dump(dst/'comparacion.json',dict(entrada=m,paquetes=[h1,h2],resultados=checks,ARI_75_150=sensitivity,
  varianza=get(A/'svd.json'),svd_sha256=sha(A/'svd.npy'),codigo_lloyd=sha(root/'lloyd.py')))
 for folder,label in ((A,'R1'),(B,'R2')):
  for f in ('entrada.json','grupos.json','svd.json','fin.json'):
   (dst/(label+'_'+f)).write_bytes((folder/f).read_bytes())
 with (dst/'composicion.csv').open('w',newline='',encoding='utf-8-sig') as stream:
  w=csv.writer(stream);w.writerow(['d','K','grupo_local','n',*PUBLIC,'silueta_global','12 términos de mayor peso'])
  for key,v in p.items():
   for idx,g in enumerate(v['grupos']):
    w.writerow([*key[1:].split('_k'),idx,g['n'],*[g['fuentes'].get(f,0) for f in PUBLIC],v['silueta'],', '.join(g['terminos'])])
 print(checks,sensitivity)
if __name__=='__main__':compare(*map(Path,sys.argv[1:]))
