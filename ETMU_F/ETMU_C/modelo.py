"""ETMU C1.1. Cálculo independiente de las ecuaciones 6.3 a 6.6."""
from pathlib import Path
import math,json
from decimal import Decimal,ROUND_HALF_UP
BASE=Path(__file__).resolve().parent
def get(name):return json.loads((BASE/'reglas'/(name+'.json')).read_text(encoding='utf8'))
REG=get('registro')['metricas'];P=get('parametros');S=get('sectores')
def require(q,why):
 if not q:raise ValueError(why)
def rnd(x,n=3):return float(Decimal(str(x)).quantize(Decimal(1).scaleb(-n),rounding=ROUND_HALF_UP))
def unit(x):
 require(isinstance(x,(int,float)) and 0<=x<=1,'Fuera de [0,1]');return x
def clip(x):return max(0,min(1,x))
def sector(k):
 s=S[k];m=s['M6']
 if s['n_uk'] is None:
  m=rnd(sum(Decimal(str(v)) for v in s['rango6'])/2,2)
 v=rnd(Decimal('.70')*Decimal(str(s['J']))+Decimal('.30')*Decimal(str(s['D'])))
 require(m==s['M6'] and v==s['M7'],'Estimación sectorial inconsistente')
 return {'M6':m,'M7':v}
def normal(i,x,a=None,*,cuentas_obligadas=None,retrospectivo=False):
 """Los pares representan numerador y denominador. None distingue un faltante del cero."""
 if x is None:return None
 a=P['anclas'] if a is None else a
 op=REG[i]['regla']
 if op=='densidad':
  if not isinstance(x,(tuple,list)) or len(x)!=4 or None in x:return None
  fam,total,p25,p90=x
  require(fam>=0 and total>0 and p90>p25>=0,'Anclas de E1')
  return clip((100*fam/total-p25)/(p90-p25))
 if i=='E5' and not retrospectivo:require(cuentas_obligadas is True,'Justificar la población obligada a autenticar')
 if isinstance(x,(tuple,list)):
  n,d=x
  if n is None or d is None:return None
  require(n>=0 and d>=0,'Conteos negativos')
  if d==0:
   if i in ('E2','E3'):return int(n>0)
   require(n==0,'Numerador sin población')
   return 1 if i=='U4' else None
  x=n/d
 require(math.isfinite(x) and x>=0,'Entrada no válida '+i)
 if op=='exceso':
  require(a[i]>1,'Ancla inválida');return clip((x-1)/(a[i]-1))
 if op=='tope':return clip(unit(x)/a[i])
 if op in ('inactividad','complemento'):return 1-unit(x)
 if op=='ordinal':
  require(x in (1,2,3,4),'Categoría E8');return (x-1)/3
 if op=='dias':return clip(1-x/a[i])
 return unit(x)
def calidad(k,phi,s):
 require(k in (1,.75,.5,.25,.1) and phi in (1,.8,.55,.3,.1) and s in (1,.75,.5,.2),'Bandas inválidas')
 return k*phi*s
def media(values,weights):
 pairs=[(unit(x),weights[k]) for k,x in values.items() if x is not None]
 require(all(math.isfinite(w) and w>=0 for x,w in pairs),'Peso inválido')
 den=math.fsum(w for x,w in pairs)
 return math.fsum(x*w for x,w in pairs)/den if den else None
def protegido(valores,pesos,conf,brecha,prev=None):
 """Solo T y U, mismo alcance, anclas, pesos base y conjunto de métricas en ambos cortes."""
 keys=set(valores);require(keys==set(pesos)==set(conf)==set(brecha),'Alcance incompleto')
 if prev is not None:require(prev['pesos']==pesos and set(prev['conf'])==keys,'Referencia incompatible')
 actual={k:unit(conf[k]) if valores[k] is not None else 0 for k in keys}
 m=media(valores,{k:pesos[k]*actual[k] for k in keys})
 baseline=prev.get('base') if prev else None
 flags=sorted(k for k in keys if unit(brecha[k])>.2 or actual[k]==0 or
   (baseline is not None and (actual[k]<baseline['conf'][k] or brecha[k]>baseline['brecha'][k])))
 ref=prev['final'] if prev else None
 final=m
 if flags:final=min(m,ref) if m is not None and ref is not None else None
 if not flags:baseline=dict(conf=actual.copy(),brecha=brecha.copy())
 return dict(base=baseline,media=m,final=final,referencia=ref,conf=actual,brecha=brecha.copy(),pesos=pesos.copy(),degradadas=flags)
def indicador(c,coef=None,eps=None):
 eps=P['epsilon'] if eps is None else eps;coef=P['coeficientes'] if coef is None else coef
 require(eps>0 and math.isfinite(eps) and set(c)==set(coef)==set('ETMU'),'Parámetros incompletos')
 require(all(math.isfinite(x) and x>=0 for x in coef.values()),'Coeficiente inválido')
 if None in c.values():return dict(z=None,L=None,momios=None,aportes={})
 contrib={k:(1 if k in 'EM' else -1)*coef[k]*math.log(eps+unit(c[k])) for k in 'ETMU'}
 z=math.fsum(contrib.values());expo=math.exp(-abs(z))
 L=1/(1+expo) if z>=0 else expo/(1+expo)
 require(0<L<1,'Saturación de precisión, utilizar aritmética extendida')
 return dict(z=z,L=L,momios=math.exp(z),aportes=contrib)
def calcular(raw,sec,*,factor=None,octubre=False,anclas=None,extra=None):
 """Perfil retrospectivo. La operación con confianza variable usa protegido por separado."""
 norm={k:normal(k,raw.get(k),anclas,retrospectivo=True) for k in REG}
 norm['E1']=None
 if not octubre:norm.update(sector(sec))
 if extra:norm.update(extra)
 w={k:r['factor'] for k,r in REG.items()}
 if factor is not None:w['M6']=unit(factor)
 if octubre:w['M6']=w['M7']=0
 require(all(norm[k] is not None for k in REG if w[k]>0),'Falta entrada del perfil histórico')
 groups={};shares={}
 for g in 'ETMU':
  v={k:x for k,x in norm.items() if k.startswith(g)}
  groups[g]=media(v,w);total=sum(w[i] for i in v if v[i] is not None)
  shares.update({i:w[i]/total if v[i] is not None else 0 for i in v})
 return dict(componentes=groups,normalizadas=norm,pesos=shares,**indicador(groups))
