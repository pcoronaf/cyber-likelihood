"""Controles de cálculo y de los límites de la interpretación. Sin datos de campo."""
from comparar import ari, canon
from replica import *
from lloyd import silhouette
from auditoria import lex,params
from corpus_audit import decisions,shingles,jaccard,compare
import tempfile, unittest
class Pruebas(unittest.TestCase):
 def test_lexico(self):
  l=lex()
  self.assertEqual((l["comunes"],l["extraccion"],l["normalizacion"],l["lemas"],l["semilla"]),(127,131,127,91,253))
  self.assertEqual(l['solo_extraccion'],['attack','motive','sector','type'])
 def test_equivalencia(self):
  a=np.array([0,0,1,1,2,2]);b=np.array([2,2,0,0,1,1]);c=np.array([2,0,2,0,1,1])
  self.assertTrue(np.array_equal(canon(a),canon(b)));self.assertEqual(ari(a,b),1)
  self.assertLess(ari(a,c),1)
 def test_silueta(self):
  rng=np.random.RandomState(42)
  x=unit(rng.standard_normal((25,7)));l=np.repeat([0,1,2,3],[6,10,8,1])
  x[2]=0
  m=1-x@x.T;v=[]
  for i,g in enumerate(l):
   own=m[i,(l==g)&(np.arange(len(l))!=i)]
   if not len(own):v.append(0);continue
   a=own.mean();b=min(m[i,l==j].mean() for j in set(l)-{g})
   v.append((b-a)/max(a,b))
  self.assertAlmostEqual(float(np.mean(v)),silhouette(x,l),places=12)
 def test_parametros(self):self.assertEqual(params(),(8,32))
 def test_nueve(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)
   for n,ids in [('a',range(12)),('b',range(3,24))]:
    with (p/n).open('w',newline='') as f:
     w=csv.writer(f);w.writerow(['source','id','summary'])
     for i in ids:w.writerow(['VCDB',i,'texto'+str(i)])
   self.assertEqual(compare(p/'a',p/'b',p/'c'),dict(shared=9,left_only=3,right_only=12,net_right_minus_left=9))
 def test_candidatos(self):
  a=''.join(chr(i) for i in range(0x4e00,0x4e00+104))
  rows=[dict(source='prueba',summary=t) for t in (a,a[:-9],a[:-8],a)]
  self.assertEqual(jaccard(shingles(a),shingles(a[:-8])),.92)
  def rule(v):return decisions(rows,lambda i:range(4),v,csv.writer(io.StringIO()))
  self.assertEqual(rule(False),{1,2,3});self.assertEqual(rule(True),{2,3})
if __name__=='__main__':unittest.main(verbosity=2)
