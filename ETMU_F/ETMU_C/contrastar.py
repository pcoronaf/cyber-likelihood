"""Cotejo de la instantánea v1.0-thesis y generación de la tabla 13 bajo el perfil C1.1."""
from modelo import *
import csv,sys,hashlib,re
def contrastar(libro,tabla,carpeta,yaml=None):
 dst=Path(carpeta);dst.mkdir(exist_ok=True,parents=True)
 load=lambda f:json.loads(Path(f).read_text(encoding='utf8'))
 t=load(tabla);book=load(libro)
 require(len(REG)==len(t)==len(book)==27,'Número de métricas')
 if yaml is not None:
  require(hashlib.sha256(Path(yaml).read_bytes()).hexdigest()==get('registro')['sha256_yaml'],'El YAML no es la instantánea auditada')
  # Este lector solo acepta la instantánea bloqueada por huella, no YAML general.
  bloques=Path(yaml).read_text(encoding='utf8').split('metrics:\n- id: ')[-1].split('\nconfidence_model:')[0].split('\n- id: ')
  require(len(bloques)==27,'Bloques')
 with (dst/'cotejo.csv').open('w',encoding='utf-8-sig',newline='') as f, (dst/'tabla13.csv').open('w',encoding='utf-8-sig',newline='') as g:
  wr=csv.writer(f);tab=csv.writer(g);wr.writerow(['ID','Campos libro iguales','Nombre Word','Orientación','Uso','Regla previa','Regla C1.1','Naturaleza del ajuste'])
  tab.writerow(['ID','Métrica','Constructo y orientación','Normalización aplicada','En la evaluación'])
  for h,(key,r) in enumerate(REG.items()):
   hist=r['historico'];row=book[h];old=t[h];new=r['tabla13']
   require(len(hist)==len(row)==19,'Campos')
   if yaml is not None:
    fields=re.sub(r'\n    +',' ',bloques[h]).split('\n  ')
    canonical=dict(id=fields[0])
    for line in fields[1:]:
     k,v=line.split(':',1);v=v.strip()
     if v.startswith("'") and v.endswith("'"):v=v[1:-1].replace("''","'")
     if k.startswith('weight_'):v=None if v=='null' else float(v)
     canonical[k]=v
    require(canonical==hist,'YAML distinto '+key)
   for j,(k,v) in enumerate(hist.items()):
    if k=='construct':v=dict(E='Exposure',T='Traceability',M='Motivation',U='Systems Update')[v]
    require(v==row[j] or (isinstance(v,float) and isinstance(row[j],(int,float)) and abs(v-row[j])<1e-6),'Libro '+key+' '+k)
   require(old[0]==key and new[:3]==old[:3] and new[4]==old[4],'Tabla 13 '+key)
   require(r['componente']==key[0] and r['orientacion'] in old[2] and (r['factor']>0)==old[4].startswith('Sí'),'Inconsistencia de uso')
   note={'E1':'Exclusión por denominador','E5':'Supuesto poblacional','M6':'Sustitución por prevalencia','M7':'Sustitución por índice'}.get(key,'Mismo sentido y regla en la evaluación')
   wr.writerow([key,19,old[1],old[2],old[4],old[3],new[3],note]);tab.writerow(new)
 print('27 métricas. Cotejo de 513 campos del libro y generación de tabla 13.')
if __name__=='__main__':contrastar(*sys.argv[1:])
