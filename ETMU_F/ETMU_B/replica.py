"""Replicación alternativa de abril. Datos privados fuera del paquete. Python 3.12 + NumPy."""
import os
os.environ.update(OPENBLAS_NUM_THREADS="1",OMP_NUM_THREADS="1",PYTHONUTF8="1")
import sys, csv, io, json, zipfile, pickle, re, math, subprocess, hashlib, platform, runpy
from pathlib import Path
from collections import Counter
import numpy as np
root=Path(__file__).resolve().parent
base=root/'base'
sys.path.insert(0,str(base))
from corpus_audit import sha, row_key, PUBLIC
def digest(x):return hashlib.sha256(x).hexdigest()
def dump(p,x):Path(p).write_text(json.dumps(x,indent=2,ensure_ascii=False,allow_nan=False,sort_keys=True),encoding='utf8')
def prepare(src):
 with zipfile.ZipFile(src) as z:data=z.read("merged_corpus.csv")
 assert digest(data)=="91c42f5edd3719f635a853690bb9c0ef51b6f5e656ba3640e00e0f4a00b82377"
 rows=list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'))))
 assert len(rows)==27236 and set(r['source'] for r in rows)==set(PUBLIC)
 stat={k:dict(recibidas=0,cortas=0,modeladas=0) for k in PUBLIC}
 Path("output").mkdir()
 with open("output/merged_corpus.pkl","xb") as f:pickle.dump(rows,f)
 subprocess.run([sys.executable,str(base/'02a_extract_collocations.py')],check=True)
 nlp=runpy.run_path(str(base/'02_nlp_pipeline.py'))
 docs=[];sources=[];df=Counter();keys=[]
 with open("retencion.csv","x",encoding="utf8",newline="") as f:
  w=csv.writer(f);w.writerow(["source","id","sha256","tokens","incluida"])
  for r in rows:
   g=stat[r['source']];g["recibidas"]+=1
   t=nlp['normalize'](r['summary']).split()
   w.writerow([*row_key(r),len(t),int(len(t)>=4)])
   if len(t)<4:g["cortas"]+=1;continue
   g["modeladas"]+=1;sources.append(r['source']);keys.append(row_key(r))
   terms=Counter(' '.join(x) for n in (1,2,3) for x in zip(*(t[j:] for j in range(n))))
   df.update(terms.keys());docs.append(terms)
 n=len(docs);voc=sorted(w for w,f in df.items() if 10<=f<=.9*n);lookup={w:j for j,w in enumerate(voc)}
 ii=[];jj=[];vv=[]
 for i,doc in enumerate(docs):
  for w,f in doc.items():
   if w in lookup:
    ii.append(i);jj.append(lookup[w]);vv.append((1+math.log(f))*(1+math.log((1+n)/(1+df[w]))))
 i,j,v=map(np.asarray,(ii,jj,vv));a=np.sqrt(np.bincount(i,v*v,minlength=n));v/=a[i]
 report=dict(archivo=sha(src),csv=digest(data),python=platform.python_version(),numpy=np.__version__,
    scripts={f.name:sha(f) for f in (base/'02_nlp_pipeline.py',base/'02a_extract_collocations.py',root/'replica.py',root/'lloyd.py') if f.exists()},
    frases=len(nlp['PHRASES']),tabla=sha("output/phrase_table.py"),conteos=stat,
    orden=digest(json.dumps(keys).encode()),n=n,V=len(voc),nnz=len(v),ceros=int(sum(a==0)))
 print(report,flush=True);dump("entrada.json",report)
 np.savez("tf.npz",i=i,j=j,v=v,voc=voc,source=sources)
 return report
def unit(x):return x/np.maximum(1e-25,np.linalg.norm(x,axis=1,keepdims=True))
def svd():
 dat=np.load("tf.npz");i,j,v=map(dat.get,("i","j","v"));n=len(dat["source"]);m=len(dat["voc"])
 def mul(x,tr=False):
  r,c,l=(j,i,m) if tr else (i,j,n)
  return np.stack([np.bincount(r,v*col[c],minlength=l) for col in np.ascontiguousarray(x.T)],axis=1)
 def ortho(x):return np.linalg.qr(x,mode="reduced")[0]
 Q=np.random.RandomState(42).standard_normal((m,170))
 for g in range(5):
  print("Potencia",g,flush=True)
  Q=ortho(mul(ortho(mul(Q)),True))
 Q=ortho(mul(Q))
 V,_,_=np.linalg.svd(mul(Q,True),full_matrices=False)
 Z=mul(V[:,:150]);np.save("svd.npy",Z)
 var=(v@v)/n-np.sum((np.bincount(j,v,minlength=m)/n)**2)
 dump("svd.json",{str(k):float(Z[:,:k].var(axis=0).sum()/var) for k in (75,150)})
if __name__=="__main__":
 src=Path(sys.argv[1]).resolve();dest=Path(sys.argv[2]).resolve()
 dest.mkdir(parents=True,exist_ok=False);os.chdir(dest)
 prepare(src);svd()
 if (root/'lloyd.py').exists():subprocess.run([sys.executable,str(root/'lloyd.py')],check=True)
