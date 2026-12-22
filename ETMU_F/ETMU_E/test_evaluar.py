import unittest
from evaluar import *
class Validacion(unittest.TestCase):
    def setUp(self):
        self.v,self.s,self.i,self.j,self.t,self.m,_=sintetico()
    def test_cauchy(self):
        self.assertAlmostEqual(pstudent(1,1),.5,12)
    def test_t(self):
        for gl,t in [(8,2.3060041352),(9,2.2621571629),(12,2.1788128297),(13,2.1603686565),(14,2.1447866879)]:
            self.assertAlmostEqual(pstudent(t,gl),.05,8)
    def test_gl(self):
        r=h1(self.v,self.s,self.i,self.j,self.t)
        self.assertEqual([q['gl'] for q in r],[13,12,12,9,8,8]*2)
    def test_sin_sector(self):
        k=self.s!='A'
        r=h1(self.v[:,k],self.s[k],self.i[k],self.j[k],self.t[k])
        self.assertEqual(r[-1]['gl'],6)
    def test_denominador(self):
        self.i[0]=0
        with self.assertRaises(ValueError):h1(self.v,self.s,self.i,self.j,self.t)
    def test_colinealidad(self):
        with self.assertRaises(ValueError):parcial(self.i,self.j,self.t,self.t)
    def test_rangos(self):
        np.testing.assert_allclose(rangos(np.array([1,4,2,2])),[1,4,2.5,2.5])
    def test_residuos(self):
        x,y,c=self.i,self.j,self.t
        a,b=cor(x,c),cor(y,c)
        self.assertAlmostEqual((cor(x,y)-a*b)/math.sqrt((1-a*a)*(1-b*b)),parcial(x,y,c)['r'],12)
    def test_loo(self):
        x=self.v[0,:,4];y=self.i
        errores=[]
        for j in range(len(y)):
            ix=np.arange(len(x))!=j
            a,b=np.polyfit(x[ix],y[ix],1);errores.append(y[j]-a*x[j]-b)
        self.assertAlmostEqual(np.mean(np.square(errores))**.5,ajuste(y,x)['RMSE_LOO'],10)
    def test_coeficientes(self):
        self.assertEqual(variantes(self.v,self.m,self.s,self.i,self.j,self.t)[0]['rs'],1.)
    def test_simetria(self):
        self.assertAlmostEqual(ind(np.array([.7,.7,.2,.2])),.5)
    def test_bloques(self):
        self.assertEqual(len(variantes(self.v,self.m,self.s,self.i,self.j,self.t)),9)
    def test_gl_estratos(self):
        x=self.v[0,:,4];y=self.i
        a,b=[np.array([val-ar[self.s==g].mean() for val,g in zip(ar,self.s)]) for ar in (x,y)]
        self.assertAlmostEqual(cor(a,b),parcial(x,y,*diseno(self.s))['r'])
    def test_privacidad_demo(self):
        self.assertEqual(len(np.unique(self.s)),5)
        self.assertTrue(set(self.s)==set('ABCDE'))
if __name__=='__main__':unittest.main()
