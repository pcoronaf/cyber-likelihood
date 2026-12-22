"""ETMU-E1.0. Cada fila analítica representa una organización."""
from pathlib import Path
import argparse, json, csv, math, hashlib, zipfile, itertools, sys
import numpy as np
from statistics import NormalDist
from modelo import calcular, rnd, require
def guardar(p,x):
    p.write_text(json.dumps(x,ensure_ascii=False,indent=2,allow_nan=False,default=lambda v:v.tolist()),encoding='utf8')
def tabla(p,filas):
    with p.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(filas[0]));w.writeheader();w.writerows(filas)
def pstudent(t,gl):
    # Integral exacta para gl entero con la sustitución t=sqrt(gl)*tan(theta).
    theta=math.atan2(math.sqrt(gl),abs(t));s=math.sin(theta);c=math.cos(theta)
    a,b=theta,1-c
    for j in range(2,gl): a,b=b,((j-1)*a-c*s**(j-1))/j
    I=a if gl==1 else b
    return min(1.,max(0.,2*I*math.gamma((gl+1)/2)/math.gamma(gl/2)/math.sqrt(math.pi)))
def design(n,cols):
    return np.column_stack([np.ones(n),*cols])
def coef(X,y):return np.linalg.lstsq(X,y,rcond=None)[0]
def residual(X,y):return y-X@coef(X,y)
def cor(x,y):return float(np.corrcoef(x,y)[0,1])
def rangos(x):
    return np.array([1+(x<v).sum()+((x==v).sum()-1)/2 for v in x])
def parcial(x,y,*cols):
    n=len(x);X=design(n,cols);rank=int(np.linalg.matrix_rank(X));df=n-rank-1
    require(rank==X.shape[1] and df>1,'Diseño singular o sin grados de libertad')
    a,b=residual(X,x),residual(X,y)
    require(min(np.linalg.norm(a),np.linalg.norm(b))>1e-11,'Varianza residual nula')
    r=cor(a,b);t=r*math.sqrt(df/max(1e-30,1-r*r))
    w=1.95996398454/math.sqrt(df-1);u=np.arctanh(np.clip(r,-1+1e-15,1-1e-15))
    return dict(n=n,gl=df,r=r,inf=np.tanh(u-w),sup=np.tanh(u+w),t=t,p=pstudent(t,df),
                VIF=float(np.sum((x-x.mean())**2)/(a@a)),rango=rank+1)
def diseno(sec):
    return [(sec==s).astype(float) for s in np.unique(sec)[1:]]
def h1(v,sec,pre,post,tiempo,excl='Muestra completa'):
    require((pre>0).all(),'Denominador no positivo')
    E,T,M,U,L=v[0].T;D=diseno(sec);rows=[]
    for h,x,y,ini in [('H1a',E-v[1,:,0],100*(1-post/pre),E),('H1b',v[1,:,1]-T,tiempo,T)]:
        for etiqueta,cols in [('Simple',[]),('L0',[L]),('Propio',[ini]),('Sector',D),('Propio + sector',[ini,*D]),('L0 + sector',[L,*D])]:
            rows.append(dict(exclusion=excl,contraste=h,ajuste=etiqueta,**parcial(x,y,*cols)))
    return rows
def ind(c,a=1,b=1):
    log=np.log(c+1e-6)
    return 1/(1+np.exp(-((log[...,0]+log[...,2])*a-(log[...,1]+log[...,3])*b)))
def ajuste(y,*cols):
    X=design(len(y),cols);b=coef(X,y);e=y-X@b;h=np.diag(X@np.linalg.pinv(X));gl=len(y)-len(b)
    s2=e@e/gl;se=np.sqrt(np.diag(s2*np.linalg.inv(X.T@X)))
    return dict(b=b,ee=se,R2=1-e@e/np.sum((y-y.mean())**2),RMSE_LOO=np.mean((e/(1-h))**2)**.5,
                pred=X@b,residuos=e/np.sqrt(s2*(1-h)))
def conteo(y,l):
    X=design(len(y),[l])
    def fit(alpha):
        b=coef(X,np.log(y))
        for i in range(100):
            mu=np.exp(X@b);u=1+alpha*mu
            H=X.T@((mu/u)[:,None]*X)
            paso=np.linalg.solve(H,X.T@((y-mu)/u));b+=paso
            if np.max(abs(paso))<1e-11: break
        se=np.linalg.inv(H)[1,1]**.5
        if alpha==0:ll=sum(y*np.log(mu)-mu)-sum(map(math.lgamma,y+1))
        else:
            q=1/alpha
            ll=sum(math.lgamma(k+q)-math.lgamma(q)-math.lgamma(k+1)+k*math.log(m/q)-(q+k)*math.log1p(m/q) for k,m in zip(y,mu))
        return dict(alpha=alpha,rr=math.exp(b[1]),inf=math.exp(b[1]-1.96*se),sup=math.exp(b[1]+1.96*se),logL=ll)
    lo,hi=.00001,1.
    for _ in range(40):
        a=(2*lo+hi)/3;b=(lo+2*hi)/3
        if fit(a)['logL']>fit(b)['logL']:hi=b
        else:lo=a
    return fit(0),fit((lo+hi)/2)
def resumen(v,sec,i,j,t,m,real):
    E,T,M,U,L=v[0].T;F=-np.log(T);d=i-j;red=100*d/i;n=len(i)
    A=ajuste(i,F);B=ajuste(i,L);C=ajuste(i,F,L);H=parcial(L,i,F)
    rs=cor(rangos(L),rangos(i))
    K=np.corrcoef(np.column_stack([E,T,M,U,L,F,i]).T)
    gr=np.array([[np.mean(c[sec==s]) for s in sorted(set(sec))] for c in (L,i)])
    Dt=v[1,:,1]-T
    test=d.mean()*n**.5/d.std(ddof=1)
    R=dict(incidentes=[i.sum(),j.sum(),d.sum(),red.mean(),red.std(ddof=1),100*d.sum()/i.sum(),test,pstudent(test,n-1)],
        tiempo=[t.mean(),t.std(ddof=1),np.median(t)],L=[L.mean(),L.std(ddof=1),v[1,:,4].mean(),100*np.mean(1-v[1,:,4]/L)],
        comp=K,eig=np.linalg.eigvalsh(K[:4,:4]),variacion=[cor(Dt,T),cor(Dt,v[1,:,3]-U),cor(E-v[1,:,0],Dt)],
        marg=parcial(L,i),spearman=[rs,pstudent(rs*((n-2)/(1-rs**2))**.5,n-2)],sectores=gr,entre=cor(*gr),dentro=parcial(L,i,*diseno(sec)),
        modelos=[{k:q[k] for k in ('R2','RMSE_LOO','b','ee')} for q in (A,B,C)],incremento=C['R2']-A['R2'],parcial_L=H,
        cambio_M=(m[0]-m[1]).mean(axis=0),conteos=conteo(i,L))
    if real:R['casos']=[B['pred'][[8,13]],B['residuos'][[8,13]],min(B['residuos']),max(B['residuos'])]
    return R
def variantes(v,m,sec,i,j,t):
    xs=[];base=v[:,:,4];c=v[:,:,:4]
    def anotar(name,ls):
        xs.append(dict(version=name,rs=cor(rangos(ls[0]),rangos(base[0])),r_inc=cor(ls[0],i),
         H1a=parcial(c[0,:,0]-c[1,:,0],1-j/i,ls[0])['r'],H1b=parcial(c[1,:,1]-c[0,:,1],t,ls[0])['r'],
         baja_media_pct=100*np.mean(1-ls[1]/ls[0]),bajan=int(np.sum(ls[1]<ls[0]))))
    for a,b in [(1,1),(.5,.5),(2,2),(2,1),(1,2)]:anotar(f'EM {a} TU {b}',ind(c,a,b))
    for name,idx in [('Sin M3-M5',[0,1,5,6]),('Sin M6-M7',list(range(5))),('Solo M1-M2',[0,1])]:
        f=c.copy();f[:,:,2]=np.average(m[:,:,idx],axis=2,weights=np.array([1]*5+[.50,.75])[idx])
        anotar(name,ind(f))
    anotar('Lineal',(c[:,:,0]+c[:,:,2]+2-c[:,:,1]-c[:,:,3])/4)
    return xs
def sectorial(v,m,sec,i,j,t):
    a=[(.38,.58),(.31,.51),(.38,.58),(.75,1),(.48,.91)]
    b=[(.65,.9),(.7,.95),(.2,.55),(.55,.85),(.65,.95)]
    ids=[['Finanzas','Salud','Manufactura','Educación superior','Administración pública'].index(f) for f in sec]
    salida=[]
    for g in itertools.product(*(a+b)):
        x=v[:,:,:4].copy()
        x[:,:,2]=(m[:,:,:5].sum(axis=2)+.5*np.array(g[:5])[ids]+.75*np.array(g[5:])[ids])/6.25
        L=ind(x)
        u=parcial(x[0,:,0]-x[1,:,0],1-j/i,L[0]);w=parcial(x[1,:,1]-x[0,:,1],t,L[0])
        salida.append([100*np.mean(1-L[1]/L[0]),u['r'],w['r'],u['p']>=.05,w['p']>=.05,int(np.sum(L[1]<L[0]))])
    s=np.array(salida)
    return [s[:,:3].min(0),s[:,:3].max(0),s[:,3:5].sum(0),min(s[:,5])]
def sintetico():
    rng=np.random.default_rng(20261221)
    c=rng.uniform(.25,.85,(2,15,4));m=rng.uniform(.2,.85,(2,15,7))
    c[:,:,2]=np.average(m,axis=2,weights=[1]*5+[.5,.75])
    v=np.concatenate([c,ind(c)[:,:,None]],axis=2)
    return v,np.repeat(list('ABCDE'),3),rng.integers(12,46,15),rng.integers(8,26,15),rng.integers(0,40,15),m,None
def leer(priv,archivo,out):
    tr=json.loads((priv/'traza_privada.json').read_text('utf8'))
    casos=json.loads((priv/'casos.json').read_text('utf8'))
    by={(r['periodo'],r['org']):r for r in casos}
    require(len(tr)==len(casos)==len(by)==30,'Número de cortes')
    with zipfile.ZipFile(archivo) as z:
        datos=z.read('outputs/dashboard_data.json')
    require(hashlib.sha256(datos).hexdigest()=='fcee28f81cc4f07f4780b1c91088584ad4005c95edf8f67d39e5e4fa016888d4','Panel no identificado')
    r={x['org']:x for x in json.loads(datos)['table5']}
    v=[];m=[];sec=[];filas=[];ops=[];q=[]
    for etapa in ['2025-01','2025-03']:
        for h in range(15):
            org='O'+str(h+1);a=by[etapa,org];f=tr[len(v)]
            require((f['periodo'],f['org'])==(etapa,org),'Par de cortes inválido')
            c=calcular(a['raw'],a['sector']);l=c['L']
            vec=[c['componentes'][k] for k in 'ETMU']+[l]
            require([rnd(b) for b in vec]==a['tabla22'] and abs(l-f['central']['L'])<1e-12,'Discordancia con C')
            v.append(vec);m.append([c['normalizadas']['M'+str(k)] for k in range(1,8)])
            q.append(f['p05_p50_p95'])
            if etapa=='2025-01':
                sec.append(a['sector']);row=r[org];pre,post=row['inc_pre'],row['inc_post']
                require(pre>0 and post>=0,'Conteo inválido')
                ops.append(dict(org=org,sector=a['sector'],equipos0=row['total_devices']-row['unregistered_base'],equipos1=row['reg_post'],
                     priv0=row['priv_users_base'],priv1=row['priv_post'],log0=row['log_base'],log1=row['log_post'],
                     previo=pre,posterior=post,diferencia=pre-post,cambio_pct=100*(post-pre)/pre,tiempo_pct=row['dr_delta_pct']))
            else:require(sec[h]==a['sector'],'Sector inconsistente')
            filas.append(dict(org=org,sector=a['sector'],corte=etapa,**dict(zip('ETMUL',vec))))
    tabla(out/'tabla22.csv',filas);tabla(out/'tabla23.csv',ops)
    columnas=[np.array([s[k] for s in ops]) for k in ('previo','posterior','tiempo_pct')]
    return np.array(v).reshape(2,15,5),np.array(sec),columnas[0],columnas[1],-columnas[2],np.array(m).reshape(2,15,7),np.array(q).reshape(2,15,3)
def ejecutar(out,priv=None,archivo=None):
    real=priv is not None;out.mkdir(exist_ok=True,parents=True)
    v,sec,i,j,t,m,q=leer(priv,archivo,out) if real else sintetico()
    rows=h1(v,sec,i,j,t);tabla(out/'tabla24.csv',rows)
    for tipo in ['sector','organizacion']:
        k=sec if tipo=='sector' else np.array([('O' if real else 'S')+str(u+1) for u in range(len(i))])
        a=[]
        for s in dict.fromkeys(k):
            ix=k!=s;a.extend(h1(v[:,ix],sec[ix],i[ix],j[ix],t[ix],str(s)))
        tabla(out/('sin_'+tipo+'.csv'),a)
    res=resumen(v,sec,i,j,t,m,real)
    res['datos']='privados' if real else 'sintéticos'
    if real:res['extremos']=sectorial(v,m,sec,i,j,t)
    tabla(out/'sensibilidad.csv',variantes(v,m,sec,i,j,t))
    tabla(out/'tabla25.csv',[dict(variable=k,**dict(zip(['E','T','M','U','L','menos_ln_T','incidentes'],fila))) for k,fila in zip(['E','T','M','U','L','menos_ln_T','incidentes'],res['comp'])])
    guardar(out/'estadisticos.json',res)
    if real:
        from figuras import graficas
        graficas(out,v,sec,i,j,q)
    print('Evaluación completa:',res['datos'])
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--privado',type=Path);ap.add_argument('--panel',type=Path)
    ap.add_argument('--salida',type=Path)
    a=ap.parse_args()
    if bool(a.privado)!=bool(a.panel):ap.error('Indique ambos insumos privados o ninguno para la demostración.')
    ejecutar(a.salida or Path('reservado' if a.privado else 'demo'),a.privado,a.panel)
