from pathlib import Path
import hashlib,openpyxl as xl, json,sys, re,zipfile
from lxml import etree as ET
from decimal import Decimal,ROUND_HALF_UP
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def val(p,s):return [list(r) for r in xl.load_workbook(p,read_only=True,data_only=True)[s].values]
def dump(p,v):Path(p).write_text(json.dumps(v,indent=2,ensure_ascii=False,allow_nan=False),encoding="utf8")
def extract(folder,doc,out):
 base=Path(folder);out=Path(out);out.mkdir(exist_ok=True,parents=True)
 def file(n):return base/n
 reg=file('metric_registry_likelihood_v1.0-thesis.xlsx')
 rec=file('recalculo_registro_v1.0-thesis.xlsx')
 sec=file('M6_M7_estimacion_sectorial_O1_O15_2025.xlsx')
 raw=val(rec,'Metricas_crudas');norm=val(rec,'Normalizadas');old=val(rec,'Puntajes')
 registry=val(reg,'Metric Registry')[2:]
 sector=val(sec,'Supuestos sectoriales')[3:8]
 with zipfile.ZipFile(doc) as z:x=ET.fromstring(z.read('word/document.xml'))
 def xp(a,q):return a.xpath(q,namespaces=x.nsmap)
 def table(i):
  tab=xp(x,'//w:body/w:tbl')[i]
  return [[''.join(xp(c,'.//w:t/text()')) for c in xp(r,'./w:tc')] for r in xp(tab,'./w:tr')]
 t13=table(13)[1:];t22=table(22)[1:];t15=table(15)
 assert t22[0][0]=='O1' and len(t22)==15 and len(t13)==len(registry)==27
 assert [r[0] for r in t13]==[r[0] for r in registry]
 cases=[]
 for r,n,b in zip(raw[1:],norm[1:],old[1:],strict=True):
  assert r[:3]==n[:3]==b[:3]
  org,sectorname,stage=r[:3];assert stage.startswith(('Línea base','Post'))
  idx=int(org[1:])-1
  off=2 if stage.startswith('Línea base') else 7
  assert [org,sectorname]==t22[idx][:2]
  cases.append(dict(org=org,sector=sectorname,periodo='2025-01' if off==2 else '2025-03',
   raw={k.split()[0]:v for k,v in zip(raw[0][3:],r[3:],strict=True)},
   norm={k.split()[0]:v for k,v in zip(norm[0][3:],n[3:],strict=True)},octubre=b[3:9],
   tabla22=list(map(float,t22[idx][off:off+5]))))
 assert len(set((r['org'],r['periodo']) for r in cases))==len(cases)==30
 dump(out/'casos.json',cases)
 dump(out/'libro.json',registry);dump(out/'tabla13.json',t13);dump(out/'tabla15.json',t15)
 dump(out/'sectores.json',sector);dump(out/'huellas.json',{Path(f).name:sha(f) for f in [reg,rec,sec,doc]})
if __name__=='__main__':extract(*sys.argv[1:])
