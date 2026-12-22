"""ETMU-D1.0. Python 3.10+, sin dependencias. Las disminuciones se expresan como valores positivos."""
from math import log,exp,isfinite
from decimal import Decimal
from pathlib import Path
import csv,hashlib,json,zipfile,sys
BASE=Path(__file__).resolve().parent
CAT=json.loads((BASE/'catalogo_previo.json').read_text('utf8'))
EPS=1e-6
OBJ=dict(E=.20,T=.90,M=.40,U=.85)
ANT=dict(E=.65,T=.30,M=.70,U=.25)  # Perfil artificial del prototipo
SIM=dict(E=.75,T=.25,M=.65,U=.35)  # Perfil artificial de la demostración
def verificar(x):
    if set(x)!=set(OBJ) or not all(isfinite(v) and 0<=v<=1 for v in x.values()):
        raise ValueError('Componentes incompletos o fuera de escala')
def z(x):
    verificar(x)
    return sum((1 if k in 'EM' else -1)*log(x[k]+EPS) for k in 'EMTU')
def L(x):return 1/(1+exp(-z(x)))
def gap(k,a,b):
    return max(0.,float((Decimal(str(a))-Decimal(str(b)))*(1 if k in 'EM' else -1)))
def oportunidades(x,metas=OBJ):
    verificar(x);verificar(metas)
    salida={}
    for k in x:
        d=gap(k,x[k],metas[k])
        sim=x|{k:metas[k] if d else x[k]}
        salida[k]=dict(base=x[k],meta=metas[k],brecha=d,derivada_z=(1 if k in 'EM' else -1)/(EPS+x[k]),
                       OC=d/(EPS+x[k]),dz=z(x)-z(sim),dL=L(x)-L(sim))
    return dict(sorted(salida.items(),key=lambda it:(-it[1]['OC'],it[0])))
def previo(x,n=8):
    # Réplica del prototipo, incluso su bonificación por etiquetas nominales y su redondeo.
    h={k for k in OBJ if (x[k]-OBJ[k])*(1 if k in 'EM' else -1)>.20}
    orden=[]
    for id,c in CAT.items():
        a=h.intersection(c['componentes'])
        if not a:continue
        cob=len(a)/len(h);cr=len(c['componentes'])-1
        sc=cob*c['severidad']*(1+.25*cr)
        sim=x|{k:OBJ[k] for k in a}
        orden.append(dict(id=id,activos=sorted(a),cobertura=cob,severidad=c['severidad'],cruce=cr,score=round(sc,4),
                          delta_L=round(L(x)-L(sim),4),cruce_sin_respaldo=cr>len(a)-1))
    return sorted(orden,key=lambda c:-c['score'])[:n]
def auditar(archivo):
    with zipfile.ZipFile(archivo) as zf:
        for nom,h in [('src/control_prioritization.py','6eef15b4517396160a5eabf4467c390ca7ed10407fb4c742de9f6520c8c8b010'),
                      ('src/metric_registry.py','016e432a5c3adf1c06e8a24fcb6cfc9153d3eeed6354c9e6b5a156abcc30bdb5'),
                      ('outputs/dashboard_data.json','fcee28f81cc4f07f4780b1c91088584ad4005c95edf8f67d39e5e4fa016888d4')]:
            data=zf.read(nom)
            if hashlib.sha256(data).hexdigest()!=h:raise ValueError('Fuente distinta: '+nom)
    j=json.loads(data); filas=[]; detalle=[]
    if len(j['table5'])!=15 or set(j['controls'])!={f'O{i}' for i in range(1,16)}: raise ValueError('Panel incompleto')
    for r in j['table5']:
        org=r['org']; x={k:r['base'][k] for k in OBJ}
        orig=j['controls'][org]['controls'];calc=previo(x,6)
        if len(orig)!=6:raise ValueError(org)
        for rank,(a,b) in enumerate(zip(orig,calc,strict=True),1):
            if (a['rank'],a['id'],a['score'],a['delta_L'])!=(rank,b['id'],b['score'],b['delta_L']):
                raise ValueError((org,rank,a,b))
            detalle.append([org,rank,a['id'],a['score'],a['delta_L'],int(b['cruce_sin_respaldo'])])
        filas.append([org,len(orig),len(calc),len(calc),0,len(orig),sum(t['cruce_sin_respaldo'] for t in calc),'ND','ND'])
    if len({a[0] for a in filas})!=15:raise ValueError('Duplicado')
    return filas,detalle
def exportar(archivo,salida):
    filas,detalle=auditar(archivo)
    for nombre,header,datos in [('R3.csv','organizacion,salidas_programa,revisadas,reproducidas,integrales_acreditadas,pendientes_documentales,bonos_nominales,emitidas_campo,revisadas_campo',filas),
                                 ('cotejo.csv','organizacion,orden,id,puntaje,delta_L,cruce_solo_nominal',detalle)]:
        with (salida/nombre).open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f);w.writerow(header.split(','));w.writerows(datos)
    print(filas)
    print('Bonos nominales',sum(r[6] for r in filas),'ganadores MDM',sum(a[1]==1 and a[2]=='D3F-MDM-001' for a in detalle))
# La última columna documenta la justificación de la asociación, no una arista afirmada por MITRE.
RUTAS={
 'E7':('inventario, 6.7','equipo → inventario → D3-AI','T1078, contexto de cuenta en equipo','MDM'),
 'T7':('cobertura, 6.7','equipo → bitácora → DET0560','T1078, insumo de detección','MDM LM'),
 'E4':('razón de privilegios, 6.7','cuenta → permisos → D3-UAP','T1078, revisión de privilegios','AM'),
 'T1':('prueba de política MFA','cuenta → autenticación → D3-MFA','T1078, hipótesis de prueba','MFA')}
PESOS={**{'E'+str(i):1/7 for i in range(2,9)},**{'T'+str(i):1/7 for i in range(1,8)},
       **{'U'+str(i):.2 for i in range(1,6)},**{'M'+str(i):1/6.25 for i in range(1,6)}}
def ordenar(x,politica,metas=OBJ,rutas=RUTAS):
    ops=oportunidades(x,metas)
    activos=[k for k in ops if ops[k]['brecha']>0]
    elegibles={};pendientes={};grupos={}
    for m,(v,t) in politica.items():
        if m not in PESOS or v is None or t is None:
            pendientes[m]='Falta dato, meta o peso accionable';continue
        if not (0<=v<=1 and 0<=t<=1):raise ValueError(m)
        if m[0] not in activos or gap(m[0],v,t)<=.20:continue
        elegibles[m]=dict(valor=v,meta=t,peso=PESOS[m],brecha=gap(m[0],v,t))
        ruta=rutas.get(m)
        if not ruta or len(ruta)!=4 or not all(ruta):
            pendientes[m]='Revisión de ruta';continue
        for id in set(ruta[3].split()):
            grupos.setdefault(id,set()).add(m)
    orden=[]
    for clave,ms in grupos.items():
        id='D3F-'+clave+'-001' if clave!='MFA' else 'SIM-MFA'
        sev=.8 if clave=='MFA' else CAT[id]['severidad']
        cob=len(ms)/len(elegibles);cr=len({m[0] for m in ms})-1
        sim=x.copy()
        for m in sorted(ms):
            v,t=politica[m]
            sim[m[0]]+=(t-v)*PESOS[m]
        orden.append(dict(id=id,metricas=sorted(ms),rutas={m:rutas[m][:3] for m in sorted(ms)},cobertura=cob,
                       severidad=sev,cruce=cr,score=cob*sev*(1+.25*cr),simulacion=sim,
                       L_meta=L(sim),delta_L=L(x)-L(sim)))
    orden.sort(key=lambda c:(-c['score'],-c['delta_L'],c['id']))
    return dict(base=x,L=L(x),oportunidades=ops,activos=activos,deficits=elegibles,pendientes=pendientes,orden=orden)
def perfiles():
    casos=[]
    for m in ('T7','T1'):
        valores={f'T{i}':(.1 if f'T{i}'==m else .8) for i in range(1,8)}
        x=dict(E=.2,M=.4,U=.85,T=sum(valores.values())/7)
        prueba=ordenar(x,{k:(v,1.) for k,v in valores.items()},rutas={'T1':RUTAS['T1'],'T7':('perfil sintético','bitácora → DET0560','T1078','LM')})
        prueba['valores']=valores
        prueba['solo_T']='registro central' if x['T']<.9 else None
        casos.append(prueba)
    return casos
def ejemplo(base=SIM, anterior=ANT, valores=None, t_final=.8):
    if valores is None:
        valores={'T7':.15,'E7':.40,'E4':.85}
    metas={'T7':1.,'E7':0.,'E4':.30}
    politica={k:(valores[k],meta) for k,meta in metas.items()}
    return dict(version='ETMU-D1.0',anterior=dict(entradas=anterior,L=L(anterior),orden=previo(anterior,6)),
        contraste_misma_regla_con_C=previo(base,6),
        escenario=ordenar(base,politica),
        ilustracion_T_redondeada=oportunidades(base|{'T':round(base['T'],3)},OBJ|{'T':round(t_final,3)})['T'],
        perfiles_sinteticos=perfiles())

def ejemplo_campo(panel,traza,org='O14'):
    # exportar comprueba las huellas del panel antes de llamar a esta función.
    with zipfile.ZipFile(panel) as z:
        tabla=json.loads(z.read('outputs/dashboard_data.json'))['table5']
    previo_org,=[fila['base'] for fila in tabla if fila['org']==org]
    anterior={k:previo_org[k] for k in OBJ}
    filas=json.loads(Path(traza).read_text(encoding='utf8'))
    cortes={r['periodo']:r['central'] for r in filas if r['org']==org}
    if set(cortes)!={'2025-01','2025-03'}:
        raise ValueError('Se requieren dos cortes para el ejemplo de campo.')
    inicial=cortes['2025-01']
    return ejemplo(inicial['componentes'],anterior,inicial['normalizadas'],
                   cortes['2025-03']['componentes']['T'])

if __name__=='__main__':
    if len(sys.argv)>3:
        raise SystemExit('Uso: python priorizar.py [panel.zip [traza_privada.json]]')
    destino=Path('salida')
    destino.mkdir(exist_ok=True)
    if len(sys.argv)>1:
        exportar(sys.argv[1],destino)
    if len(sys.argv)==3:
        resultado=ejemplo_campo(sys.argv[1],sys.argv[2])
    elif len(sys.argv)==1:
        resultado=ejemplo()
        resultado['datos']='sintéticos'
    else:
        resultado=None
    if resultado is not None:
        (destino/'traza.json').write_text(json.dumps(resultado,ensure_ascii=False,indent=2)+chr(10),'utf8')
    print('Resultados en',destino.resolve())
