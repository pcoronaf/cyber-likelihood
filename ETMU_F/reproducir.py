"""Ejecución integrada ETMU F. Los datos y productos de campo permanecen fuera del código."""
from pathlib import Path
import sys,os,subprocess,shutil,tempfile,importlib.metadata as md,csv,json,argparse,re
ROOT=Path(__file__).resolve().parent
ap=argparse.ArgumentParser()
ap.add_argument('modo',choices=['demo','campo','corpus'])
ap.add_argument('--datos',type=Path)
ap.add_argument('--tesis',type=Path)
ap.add_argument('--panel',type=Path)
ap.add_argument('--abril',type=Path)
ap.add_argument('--abril2',type=Path)
ap.add_argument('--salida',required=True,type=Path)
a=ap.parse_args()
if not __debug__ or sys.version_info[:2]!=(3,12):ap.error('Use Python 3.12 sin -O.')
for r in (ROOT/'requirements.txt').read_text().splitlines():
 k,v=r.split('==')
 if md.version(k)!=v:ap.error('Versión requerida '+r)
def ruta(p):return p.resolve() if p else None
folder,doc,panel,abr,abr2=map(ruta,[a.datos,a.tesis,a.panel,a.abril,a.abril2])
out=ruta(a.salida)
if a.modo=='campo':
 if not all([folder,doc,panel]):ap.error('Faltan insumos privados. Indique --datos --tesis --panel o ejecute demo por separado.')
 files=[doc,panel]+[folder/k for k in ['metric_registry.yaml','metric_registry_likelihood_v1.0-thesis.xlsx','recalculo_registro_v1.0-thesis.xlsx','M6_M7_estimacion_sectorial_O1_O15_2025.xlsx']]
 if not all(p.is_file() for p in files):ap.error('Expediente privado incompleto. Consulte README.md. La demostración es independiente.')
if a.modo=='corpus' and not all(f and f.is_file() for f in [abr,abr2]):ap.error('Indique los dos archivos de abril.')
if out.is_relative_to(ROOT.parent) or out.exists():ap.error('Use una ruta nueva fuera del repositorio.')
os.environ.update(OPENBLAS_NUM_THREADS="1",OMP_NUM_THREADS="1",PYTHONUTF8="1",PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1")
os.environ.pop('PYTHONPATH',None)
out.mkdir(parents=True)
def run(key,*args):
 print(key,args[0],flush=True)
 with (out/'ejecucion.log').open('ab') as h:
  subprocess.run([sys.executable,*args],cwd=tmp/('ETMU_'+key),check=True,stdout=h,stderr=h)
def leer(n):
 with (out/'E'/n).open(encoding='utf-8-sig') as f:return list(csv.DictReader(f))
def exigir(c): 
 if not c:raise ValueError('No se cumple el criterio de aceptación.')
with tempfile.TemporaryDirectory() as d:
 tmp=Path(d)
 for q in 'BCDE':shutil.copytree(ROOT/('ETMU_'+q),tmp/('ETMU_'+q))
 if a.modo=='demo':
  run('B','pruebas_adicionales.py')
  run('B/base','-m','unittest','discover','-s','tests','-p','test_corpus.py','-v')
  run('C','-m','unittest','discover','-s','pruebas','-v')
  run('D','-m','unittest','-v')
  run('E','-m','unittest','-v')
  run('C','demostracion.py')
  run('D','priorizar.py')
  run('E','evaluar.py','--salida',out/'E')
  for k,n in [('C','salida'),('D','salida')]:
   shutil.copytree(tmp/('ETMU_'+k)/n,out/k)
  exigir(abs(json.loads((out/'C/traza.json').read_text(encoding='utf8'))['A4']['L']-0.196653)<5e-7)
  exigir(json.loads((out/'D/traza.json').read_text(encoding='utf8'))['datos']=='sintéticos')
  exigir(json.loads((out/'E/estadisticos.json').read_text(encoding='utf8'))['datos']=='sintéticos')
  print('Demostración independiente completada. Ejemplos de C y D y evaluación sintética de E.')
 elif a.modo=='corpus':
  for i,q in enumerate([abr,abr2],1):run('B','replica.py',q,out/('R'+str(i)))
  run('B','comparar.py',out/'R1',out/'R2',out/'contraste')
 else:
  c=out/'C'
  run('C','extraer.py',folder,doc,c)
  run('C','contrastar.py',c/'libro.json',c/'tabla13.json',c/'cotejo',folder/'metric_registry.yaml')
  run('C','historico.py',c)
  run('D','priorizar.py',panel,c/'traza_privada.json')
  shutil.copytree(tmp/'ETMU_D/salida',out/'D')
  run('E','evaluar.py','--privado',c,'--panel',panel,'--salida',out/'E')
  m=leer('tabla22.csv');r=leer('tabla23.csv')
  ids={i['org'] for i in r}
  exigir(len(ids)==len(r)==15 and len(m)==30)
  exigir({(i['org'],i['corte']) for i in m}=={(o,t) for o in ids for t in ['2025-01','2025-03']})
  vals={(i['org'],i['corte']):float(i['L']) for i in m}
  exigir(all(vals[o,'2025-01']>vals[o,'2025-03'] for o in ids))
  exigir([sum(int(i[k]) for i in r) for k in ('previo','posterior')]==[406,249])
  for h,target in [('H1a',0.887),('H1b',0.716)]:
   line,=[i for i in leer('tabla24.csv') if i['contraste']==h and i['ajuste']=='Simple']
   exigir(abs(float(line['r'])-target)<0.0005)
  (out/'A.json').write_text(json.dumps(dict(meses=13,combinaciones_teoricas=13*len(ids),sin_febrero_teoricas=12*len(ids),mediciones=len(m),pares=len(ids),serie_mensual_completa=False),indent=2))
  print('Cortes, pares, sentido del cambio, totales y correlaciones simples verificados.')
