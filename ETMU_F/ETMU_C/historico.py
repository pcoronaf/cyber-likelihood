"""Las entradas por organización y las salidas detalladas quedan en la carpeta privada."""
from modelo import *
import sys,csv,numpy as np,platform,hashlib
def write(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False),encoding='utf8')
def simulacion(datos):
 d=P['simulacion'];n=d['extracciones'];gen=np.random.Generator(np.random.PCG64(d['semilla']))
 a={k:gen.uniform(*v,n) for k,v in sorted(d['uniformes'].items())}
 grupos={c:[k for k in REG if k[0]==c and k!='E1'] for c in 'ETMU'}
 w={}
 for c,ids in grupos.items():
  w[c]=gen.dirichlet([d['dirichlet_por_metrica']]*len(ids),size=n)*np.array([REG[k]['factor'] for k in ids])
  w[c]/=w[c].sum(axis=1,keepdims=True)
 out=[]
 for r in datos:
  vals=calcular(r['raw'],r['sector'])['normalizadas']
  for k in ('E2','E3','E4','E6','U2'):
   v=r['raw'][k]
   vec=(v-1)/(a[k]-1) if k in ('E2','E3') else (1-v/a[k] if k=='U2' else v/a[k])
   vals[k]=np.clip(vec,0,1)
  if S[r['sector']]['n_uk'] is None:vals['M6']=a['M6_gobierno']
  cc={c:sum(w[c][:,j]*vals[k] for j,k in enumerate(ids)) for c,ids in grupos.items()}
  z=sum((1 if g in 'EM' else -1)*P['coeficientes'][g]*np.log(P['epsilon']+cc[g]) for g in 'ETMU')
  out.append(1/(1+np.exp(-z)))
 return np.array(out)
def audit(folder):
 root=Path(folder);d=json.loads((root/'casos.json').read_text(encoding='utf8'))
 d.sort(key=lambda r:(r['periodo'],int(r['org'][1:])))
 require(len(d)==30 and all(d[i]['org']==d[i+15]['org'] and d[i]['sector']==d[i+15]['sector'] and d[i]['periodo']=='2025-01' and d[i+15]['periodo']=='2025-03' for i in range(15)),'Pares inválidos')
 verify=0;der=0;ma=0.;oldmax=0.;scores=[];trace=[]
 for r in d:
  raw=r['raw'];s=r['sector']
  a=calcular(raw,s);b=calcular(raw,s,octubre=True)
  old=[*b['componentes'].values(),b['z'],b['L']]
  oldmax=max(oldmax,max(abs(v-w) for v,w in zip(old,r['octubre'],strict=True)))
  for k,x in r['norm'].items():
   require(abs(x-b['normalizadas'][k])<1e-12,k);verify+=1
  c=a['componentes'];v=list(c.values())+[a['L']]
  ma=max(ma,max(abs(x-y) for x,y in zip(v,r['tabla22'],strict=True)))
  require([rnd(x) for x in v]==r['tabla22'],r['org'])
  for k in c:
   h=1e-6 if c[k]<.999999 else -1e-6
   slope=(indicador({**c,k:c[k]+h})['L']-a['L'])/h
   require(slope*(1 if k in 'EM' else -1)>0,'monotonicidad');der+=1
  odds=math.prod(P['epsilon']+c[k] for k in 'EM')/math.prod(P['epsilon']+c[k] for k in 'TU')
  require(abs(odds-a['momios'])<1e-12,'momios')
  isgov=S[s]['n_uk'] is None
  alt=[calcular(raw,s,factor=fac if isgov else .50)['L'] for fac in (.50,.10,.25,.05)]
  scores.append(alt);trace.append(dict(org=r['org'],periodo=r['periodo'],central=a,alternativas=alt))
 require(oldmax<1e-12 and verify==720,'Recálculo previo')
 sim=simulacion(d);sim2=simulacion(d)
 require(np.array_equal(sim,sim2),'Simulación inestable')
 quant=lambda v:np.quantile(v,[.05,.5,.95],axis=-1,method='linear').T
 bounds=quant(sim);width=bounds[:,2]-bounds[:,0]
 red=1-sim[15:]/sim[:15];paired=quant(red)
 for i,t in enumerate(trace):
  t['p05_p50_p95']=bounds[i].tolist()
  if i<15:t['reduccion_pareada']=paired[i].tolist()
 write(root/'traza_privada.json',trace)
 values=np.array(scores);m=(1-values[15:]/values[:15]).mean(0)
 stats=dict(normalizaciones=verify,valores_tabla22=150,error_maximo_tabla22=ma,error_octubre=oldmax,derivadas=der,
  momentos_66=30,media_enero=float(values[:15,0].mean()),media_marzo=float(values[15:,0].mean()),
  reduccion_media=dict(zip(['factor_050','factor_010','k050_phi1_s050','k010_phi1_s050'],m.tolist())),
  p05_p50_p95_reduccion_media_pareada=quant(red.mean(0)).tolist(),
  amplitud_media=float(width.mean()),amplitud_maxima=float(width.max()),
  sin_solapamiento=int((bounds[:15,0]>bounds[15:,2]).sum()),reducciones_p05_positivas=int((paired[:,0]>0).sum()),
  O14=dict(enero=bounds[13].tolist(),marzo=bounds[28].tolist(),reduccion=paired[13].tolist()),
  semilla=P['simulacion']['semilla'],n=P['simulacion']['extracciones'],motor='PCG64',numpy=np.__version__,python=platform.python_version(),
  repeticiones=2,sha256_simulacion=hashlib.sha256(sim.astype('<f8').tobytes()).hexdigest())
 write(root/'resumen.json',stats);print(json.dumps(stats,ensure_ascii=False,indent=1))
 for i in [13,28]:print({k:v for k,v in trace[i]['central'].items() if k not in ['normalizadas','pesos']},trace[i]['alternativas'])
if __name__=='__main__':audit(sys.argv[1])
