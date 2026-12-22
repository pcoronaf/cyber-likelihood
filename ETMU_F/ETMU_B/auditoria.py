"""Controles del corpus auxiliar y de la fuente HM_ABBIATI. Genera solo agregados y números de fila."""
import csv,sys,io,json,ast,itertools,hashlib,re
from collections import Counter
from pathlib import Path
from replica import base, np, sha, dump, digest
from corpus_audit import profile,shingles,jaccard,decisions
def lex():
 def literal(name,key):
  source=ast.parse((base/name).read_text(encoding="utf8"))
  target=next(n.value for n in source.body if isinstance(n,ast.Assign) and getattr(n.targets[0],"id",None)==key)
  return ast.literal_eval(target)
 a,b='02a_extract_collocations.py','02_nlp_pipeline.py'
 p=literal(a,"STOP");q=literal(b,"STOPWORDS")
 return dict(extraccion=len(p),normalizacion=len(q),comunes=len(p&q),solo_extraccion=sorted(p-q),
  solo_normalizacion=sorted(q-p),lemas=len(literal(b,"LEMMA")),semilla=len(literal(a,"CYBER_SEED")))
def read(p):
 with open(p,encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def aux(p,q):
 a,b=read(p),read(q);stats=profile(p);stats.update(archivo=sha(p),otra_copia=sha(q))
 assert len(a)==len(b)==28067 and len(set(x["narrative"] for x in b))==len(b)
 table={r['narrative']:r for r in b}
 stats['coinciden_sin_id']=sum({k:v for k,v in r.items() if k!='record_id'}==
   {k:v for k,v in table[r['narrative']].items() if k!='record_id'} for r in a)
 stats["misma_posicion"]=sum(x['narrative']==y['narrative'] for x,y in zip(a,b))
 stats['identificadores']=Counter()
 for x in a:
  i=x["record_id"].removeprefix('SYN5_');j=table[x['narrative']]['record_id']
  typ='iguales' if i==j else 'ceros_iniciales' if i.isdigit() and i.lstrip("0")==j else 'notacion_cientifica' if re.fullmatch(r'[\d.]+E[+-]\d+',j) else 'otro'
  stats['identificadores'][typ]+=1
 stats['ejemplos']={k:next(i for i,r in enumerate(a,1) if r['source_class']==k) for k in stats["classes"]}
 return stats
def params():
 # Integración Gauss-Legendre del error promedio para umbral 0.92 y pesos iguales.
 x,w=np.polynomial.legendre.leggauss(144)
 def loss(b,r):
  fp=.46*(1-(1-(.46*(x+1))**r)**b)@w
  fn=.04*((1-(.96+.04*x)**r)**b)@w
  return .5*(fp+fn)
 return min((loss(b,r),b,r) for b in range(1,257) for r in range(1,257//b+1))[1:]
def dedup(path,dest):
 rows=[];counts=Counter();allrows=read(path)
 for i,r in enumerate(allrows):
  def clean(s):return '' if s.strip().lower() in ('na','n/a','not available','none','nan','?','undetermined','') else s.strip()
  t=clean(r["Description"]);target=clean(r["Target"])
  if not t:counts["vacias"]+=1;continue
  if len(t)<20:counts["cortas"]+=1;continue
  if target and target.lower() not in t.lower():t=target+': '+t
  rows.append(dict(source="HM_ABBIATI",summary=t,ordinal=i+1))
 b,r=params();rng=np.random.RandomState(1);prime=np.uint64(2**61-1)
 A,B=np.array([(rng.randint(1,prime,dtype=np.uint64),rng.randint(0,prime,dtype=np.uint64)) for i in range(256)]).T
 G=[shingles(x['summary']) for x in rows];buckets={};adj=[set() for x in rows]
 for i,grams in enumerate(G):
  v=np.array([int.from_bytes(hashlib.sha1(g.encode()).digest()[:4],'little') for g in grams],dtype=np.uint64)
  h=(((v[:,None]*A+B)%prime)&np.uint64(2**32-1)).min(0)
  for a in range(b):
   bucket=buckets.setdefault((a,h[r*a:r*(a+1)].tobytes()),[])
   for j in bucket:adj[j].add(i);adj[i].add(j)
   bucket.append(i)
 tp=fp=fn=0
 with (dest/'pares.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(['fila_1','fila_2','jaccard','candidato','cumple'])
  for i,j in itertools.combinations(range(len(rows)),2):
   match=j in adj[i]
   if not match and min(len(G[i]),len(G[j]))<.92*max(len(G[i]),len(G[j])):continue
   ratio=jaccard(G[i],G[j]);ok=ratio>=.92
   if ok or match:
    tp+=int(ok and match);fp+=int(match and not ok);fn+=int(ok and not match)
    w.writerow([rows[i]['ordinal'],rows[j]['ordinal'],ratio,int(match),int(ok)])
 for rule in ["lsh","verified"]:
  with (dest/(rule+".csv")).open('w',newline='') as f:
   w=csv.writer(f);w.writerow(["indice_valido_0","candidato_0","fuente","fuente_2","jaccard","eliminar"])
   gone=decisions(rows,lambda i:adj[i],rule=="verified",w)
   counts["retiradas_"+rule]=len(gone);counts["conservadas_"+rule]=len(rows)-len(gone)
 return dict(archivo=sha(path),recibidas=len(allrows),validas=len(rows),pares=len(rows)*(len(rows)-1)//2,
  bandas=b,filas_banda=r,recuperados_validos=tp,falsos_positivos=fp,omisiones=fn,**counts)
if __name__=="__main__":
 p,q,h,out=map(Path,sys.argv[1:]);out.mkdir(exist_ok=False,parents=True)
 res=dict(lexico=lex(),auxiliar=aux(p,q),suplemento=dedup(h,out))
 print(res);dump(out/"auditoria.json",res)
