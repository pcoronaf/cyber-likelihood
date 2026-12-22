import unittest
from priorizar import *
class Comprobacion(unittest.TestCase):
 def test_previo(self):
    a=previo(ANT,6)
    self.assertEqual([v['score'] for v in a],[.55,.5312,.5,.4688,.225,.2125])
    self.assertEqual([v['delta_L'] for v in a][:2],[.4749,.5041])
 def test_base(self):
    self.assertAlmostEqual(L(SIM),.8478255727794066)
    self.assertEqual(list(oportunidades(SIM)),list("TUEM"))
    self.assertEqual(max(oportunidades(SIM),key=lambda k:oportunidades(SIM)[k]['dL']),'E')
 def test_lineal(self):
    v=ejemplo()['ilustracion_T_redondeada']
    self.assertAlmostEqual(v['OC'],2.1999912000352);self.assertAlmostEqual(v['dz'],1.1631480598128998)
 def test_mdm(self):
    a,b,c=ejemplo()['escenario']['orden']
    self.assertEqual([a['id'],b['id'],c['id']],['D3F-MDM-001','D3F-LM-001','D3F-AM-001'])
    self.assertAlmostEqual(a['score'],.733333333)
    self.assertAlmostEqual(a['delta_L'],.07182601910492403)
    self.assertEqual(b['score'],c['score']);self.assertGreater(b['delta_L'],c['delta_L'])
    self.assertEqual(c['cruce'],0)
 def test_limite(self):
    self.assertFalse(ordenar(SIM,{'T7':(.8,1)})['orden'])
    self.assertTrue(ordenar(SIM,{'T7':(.7999,1)})['orden'])
 def test_sin_ruta(self):
    a=ordenar(SIM,{'T7':(.1,1),'M4':(.7,.4),'U2':(.1,.85)})
    self.assertEqual(a['orden'][0]['cobertura'],1/3)
    self.assertEqual(set(a['pendientes']),{'U2','M4'})
 def test_motivacion(self):
    r={'M4':('prueba ficticia','ruta corta → filtro','escenario de laboratorio','NF')}
    a=ordenar(SIM,{'M4':(.7,.4),'M6':(.7,.1)},rutas=r)
    self.assertIn('M6',a['pendientes'])
    self.assertAlmostEqual(a['orden'][0]['simulacion']['M'],.65-.3/6.25)
 def test_metas_cumplidas(self):
    self.assertFalse(ordenar(OBJ,{'E4':(.8,.1)})['orden'])
 def test_ausencia(self):
    self.assertIn('T7',ordenar(SIM,{'T7':(None,1)})['pendientes'])
 def test_mismo_T(self):
    a,b=perfiles()
    self.assertEqual(a['base'],b['base']);self.assertEqual(a['solo_T'],b['solo_T'])
    self.assertNotEqual(a['orden'][0]['id'],b['orden'][0]['id'])
 def test_orden_estable(self):
    a=ordenar(SIM,{'T7':(.1,1)},rutas={'T7':('s','r','t','AM LM LM')})
    self.assertEqual([v['id'] for v in a['orden']],['D3F-AM-001','D3F-LM-001'])
 def test_fuera_de_rango(self):
    with self.assertRaises(ValueError):ordenar(SIM,{'E7':(2,0)})
 def test_huellas(self):
    self.assertEqual(len(CAT),11)
 def test_pendiente(self):
    self.assertFalse(ordenar(SIM,{'T7':(.15,1)},rutas={})['orden'])
if __name__=='__main__': unittest.main()
