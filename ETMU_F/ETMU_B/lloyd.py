"""Lloyd y silueta coseno completa. Sin muestreo para el estimador principal."""
from replica import np, Path, dump, sha, Counter, unit, digest
def fit(X,k):
 n=len(X);norm=(X*X).sum(1)
 ids=np.arange(n);best=np.inf
 for seed in range(25):
  rng=np.random.RandomState(seed)
  c=[X[rng.randint(n)]]
  d=np.full(n,np.inf)
  while len(c)<k:
   d=np.minimum(d,np.maximum(0.,norm+c[-1]@c[-1]-2*(X@c[-1])))
   c.append(X[rng.choice(n,p=d/d.sum())])
  c=np.array(c);previous=None
  for it in range(300):
   labels=(X@c.T-.5*(c*c).sum(1)).argmax(1)
   if np.array_equal(labels,previous):break
   counts=np.bincount(labels,minlength=k)
   assert counts.min()>0
   c=np.stack([X[labels==j].sum(axis=0) for j in range(k)])/counts[:,None]
   previous=labels
  else:raise ValueError("No converge")
  inertia=float(norm.sum()-counts@((c*c).sum(1)))
  if inertia<best:best=inertia;result=(labels,seed,it+1)
 return (*result,best)
def silhouette(x,l):
 # Las similitudes coseno se agregan por suma de vectores unitarios.
 n=len(l);idx=np.arange(n);cnt=np.bincount(l)
 sums=np.stack([x[l==j].sum(0) for j in range(len(cnt))])
 sim=x@sums.T
 a=1-(sim[idx,l]-(x*x).sum(1))/np.maximum(1,cnt[l]-1)
 D=1-sim/cnt;D[idx,l]=np.inf;b=D.min(axis=1)
 return float(np.where(cnt[l]>1,(b-a)/np.maximum(1e-15,np.maximum(a,b)),0).mean())
def main():
 dat=np.load('tf.npz');i,j,v,src,terms=map(dat.get,('i','j','v','source','voc'))
 Z=np.load('svd.npy');out={}
 for d,ks in [(150,[4,6,8,10,12]),(75,[6,12])]:
  X=unit(np.ascontiguousarray(Z[:,:d]))
  for k in ks:
   key=f"d{d}_k{k}";print(key,flush=True)
   l,seed,it,inertia=fit(X,k);np.save(key+'.npy',l)
   sil=silhouette(X,l);samples=[]
   for t in range(5):
    idx=np.random.RandomState(1000*k+t).permutation(len(l))[:3000]
    np.save(f'muestra_{key}_{t}.npy',idx)
    samples.append(silhouette(X[idx],l[idx]))
   comp=[]
   for g in range(k):
    ix=np.flatnonzero(l==g);mask=l[i]==g
    score=np.bincount(j[mask],v[mask],minlength=len(terms))/len(ix)
    top=terms[np.argsort(-score,kind="stable")[:12]].tolist()
    comp.append(dict(n=len(ix),fuentes=dict(Counter(src[ix].tolist())),terminos=top,
     grupo=digest(ix.astype('<i8').tobytes())))
   out[key]=dict(semilla=seed,iteraciones=it,inercia=inertia,silueta=sil,submuestras=samples,grupos=comp)
   dump('grupos.json',out);print(key,sil,flush=True)
 dump("fin.json",dict(codigo=sha(__file__),particiones=len(out)))
if __name__=='__main__':main()
