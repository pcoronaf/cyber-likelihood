from demostracion import *
import unittest,random
class Grafo(unittest.TestCase):
 def setUp(self):self.g,self.w=fixture()
 def proyectar(self):
  x=sql(self.g,self.w);self.assertEqual(x,traversal(self.g,self.w));return x
 def test_A(self):
  self.assertEqual({i for t,i in self.proyectar() if t=='V'},set('hostA aislado programa vuln patron incidente regla defensa'.split()))
 def test_B(self):
  self.w['org']='B';self.assertEqual({i for t,i in self.proyectar() if t=='V'},set('hostB vuln patron defensa'.split()))
 def test_vigencia_de_propiedad(self):self.assertNotIn(('V','baja'),self.proyectar())
 def test_aislado(self):
  self.g['edges']=[r for r in self.g['edges'] if r['id']=='ais']
  self.assertEqual(self.proyectar(),[('V','aislado')])
 def test_ventana_vacia(self):
  self.w.update(start='2023-01-01',finish='2023-01-31',cutoff='2023-01-31')
  self.assertEqual(self.proyectar(),[])
 def test_filtrado(self):
  self.assertFalse({'tardio','futuro','texto','mencion','ajena','fuera','hipotesis','hostB'} & {i for _,i in self.proyectar()})
 def test_corte_posterior(self):
  self.w['cutoff']='2025-02-10'
  self.assertIn(('V','tardio'),self.proyectar());self.assertNotIn(('V','futuro'),self.proyectar())
 def test_multiples(self):
  self.assertTrue({'ejecuta','paralela','control2'}<={i for k,i in self.proyectar() if k=='E'})
 def test_reordenar(self):
  expected=self.proyectar();random.Random(42).shuffle(self.g['edges'])
  self.assertEqual(self.proyectar(),expected)
 def test_no_recursion(self):
  self.g['edges']=[r for r in self.g['edges'] if r['id']!='control']
  self.assertNotIn(('V','defensa'),self.proyectar())
 def test_origen(self):
  del self.g['nodes'][0]['version']
  with self.assertRaises(ValueError):sql(self.g,self.w)
 def test_legacy(self):
  self.assertEqual(legacy('MITIGATED_BY','DefensiveTechnique','AttackPattern',True),('MITIGATES',False))
  self.assertEqual(legacy('MITIGATED_BY','AttackPattern','Control',True),('MITIGATES',True))
  self.assertIsNone(legacy('MITIGATED_BY','Observation','DefensiveTechnique',True))
  self.assertIsNone(legacy('EXPLOITS','Vulnerability','AttackPattern',True))
  self.assertIsNone(legacy('MITIGATED_BY','DefensiveTechnique','AttackPattern'))
 def test_integracion(self):
  t=demo();self.assertEqual(len(t['A3']),27);self.assertEqual(t['A3']['T7']['valor'],.6)
  self.assertEqual(t['A3']['E1']['peso'],0);self.assertAlmostEqual(t['A3']['E2']['peso'],1/7)
  self.assertAlmostEqual(t['A4']['componentes']['M'],(1.5+.2+.375)/6.25)
  self.assertAlmostEqual(t['A4']['L'],1/(1+math.exp(-t['A4']['z'])))
class Metricas(unittest.TestCase):
 def test_cobertura(self):self.assertEqual([sum(i[0]==k for i in REG) for k in 'ETMU'],[8,7,7,5])
 def test_E1(self):
  self.assertIsNone(normal('E1',12));self.assertAlmostEqual(normal('E1',[10,100,5,15]),.5)
 def test_E5(self):
  with self.assertRaises(ValueError):normal('E5',.7)
  self.assertAlmostEqual(normal('E5',[7,8],cuentas_obligadas=True),.125)
  self.assertIsNone(normal('E5',[0,0],cuentas_obligadas=True))
 def test_E2_E3(self):
  for i in ['E2','E3']:
   self.assertEqual(normal(i,[0,0]),0);self.assertEqual(normal(i,[1,0]),1);self.assertIsNone(normal(i,[1,None]))
 def test_U(self):
  self.assertEqual(normal('U4',[0,0]),1);self.assertIsNone(normal('U5',[0,0]));self.assertEqual(normal('U2',96),0)
 def test_m6m7(self):
  self.assertEqual(sector('Administración pública'),{'M6':.7,'M7':.806})
  self.assertAlmostEqual(calidad(.1,1,.5),.05);self.assertAlmostEqual(calidad(.5,1,.5),.25)
 def test_invalidos(self):
  for k,x in [('E8',5),('E2',-1),('T1',1.1),('U2',-1),('M5',float('nan'))]:
   with self.assertRaises(ValueError):normal(k,x)
 def test_mitigante(self):
  a={'T1':.2,'T2':.8};w=dict(T1=1,T2=1);gap=dict(T1=0,T2=0)
  ref=protegido(a,w,w,gap);self.assertEqual(ref['final'],.5)
  out=protegido(a,w,dict(T1=.25,T2=1),gap,ref)
  self.assertAlmostEqual(out['media'],.68);self.assertEqual(out['final'],.5)
  self.assertIsNone(protegido(a,w,w,dict(T1=.21,T2=0))['final'])
  self.assertEqual(protegido(a,w,w,dict(T1=.2,T2=0))['final'],.5)
  self.assertIsNone(protegido(dict(T1=None,T2=None),w,w,gap,ref)['final'])
  self.assertEqual(protegido(dict(T1=None,T2=.8),w,w,gap,ref)['final'],.5)
 def test_persistencia(self):
  v=dict(U1=.2,U2=.8);w=dict(U1=1,U2=1);b=dict(U1=0,U2=0)
  state=protegido(v,w,w,b)
  for step in range(3):
   state=protegido(v,w,dict(U1=.25,U2=1),b,state)
   self.assertEqual(state['final'],.5)
  self.assertEqual(protegido(dict(U1=.6,U2=.8),w,w,b,state)['final'],.7)
 def test_ausencia(self):self.assertIsNone(indicador(dict(E=.1,T=.1,M=None,U=.5))['L'])
 def test_acotamiento(self):
  import itertools
  for values in itertools.product([0,.5,1],repeat=4):
   c=dict(zip('ETMU',values));out=indicador(c);self.assertTrue(0<out['L']<1)
   self.assertAlmostEqual(out['L'],out['momios']/(1+out['momios']),places=12)
 def test_monotonia(self):
  x=dict(E=.5,T=.5,M=.5,U=.5)
  for k in x:
   y={**x,k:.6}
   self.assertGreater((indicador(y)['L']-indicador(x)['L'])*(1 if k in 'EM' else -1),0)
   coef={**P['coeficientes'],k:0};self.assertEqual(indicador(y,coef)['L'],indicador(x,coef)['L'])
 def test_bandas(self):
  with self.assertRaises(ValueError):calidad(.8,1,1)
if __name__=='__main__':unittest.main()
