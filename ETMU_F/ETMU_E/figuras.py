"""Gráficas calculadas con Pillow. Acepta Arial o DejaVu Sans."""
from PIL import Image, ImageDraw, ImageFont
import numpy as np
from functools import lru_cache
A='#23486B';B='#007467';ink='#192E41';grid='#CCD6DD';gray='#476075'
@lru_cache(None)
def font(size,bold):
    for f in (['arialbd.ttf','DejaVuSans-Bold.ttf'] if bold else ['arial.ttf','DejaVuSans.ttf']):
        try:return ImageFont.truetype(f,size)
        except OSError:pass
    raise RuntimeError('Se requiere Arial o DejaVu Sans')
def graficas(p,v,sec,i,j,q):
    def canvas(w,h):
        nonlocal img,d
        img=Image.new('RGB',(w,h),'white');d=ImageDraw.Draw(img)
    def text(x,y,s,n=27,color=ink,anchor='mm',bold=False):d.text((x,y),s,fill=color,font=font(n,bold),anchor=anchor)
    def line(x,y,u,w,col=grid,th=2):d.line((x,y,u,w),col,width=th)
    def dot(x,y,col,r=8):d.ellipse((x-r,y-r,x+r,y+r),fill=col)
    img=d=None
    canvas(1260,1000)
    text(28,34,'Indicador L',31,ink,'lm',True)
    for x,col,label in [(285,A,'Enero'),(495,B,'Marzo')]:
        dot(x,34,col,10);text(x+20,34,label,28,col,'lm',True)
    text(1230,34,'Barras: percentiles 5 y 95',26,gray,'rm')
    X=lambda x:120+1090*x
    for k in range(11):
        x=X(k/10);line(x,80,x,942);text(x,971,'%.1f'%(k/10))
    for r in range(15):
        y=108+57.5*r
        if r and sec[r]!=sec[r-1]:line(20,y-28,1220,y-28)
        text(85,y,'O'+str(r+1),27,ink,'rm')
        line(X(v[1,r,4]),y,X(v[0,r,4]),y,'#B1BFC8',3)
        for h,col in enumerate([A,B]):
            a,b=X(q[h,r,0]),X(q[h,r,2]);line(a,y,b,y,col,5)
            for x in (a,b):line(x,y-9,x,y+9,col,3)
            dot(X(v[h,r,4]),y,col,9)
    img.save(p/'figura8.png')
    canvas(1320,720)
    text(20,35,'Incidentes',30,ink,'lm',True)
    for x,col,label in [(283,A,'Ago 2024 a ene 2025'),(788,B,'Mar a ago 2025')]:
        d.rectangle((x,23,x+26,47),col);text(x+39,35,label,28,col,'lm',True)
    Y=lambda y:641-y*10.7
    for k in range(0,51,10):
        y=Y(k);line(69,y,1300,y);text(53,y,str(k),25,gray,'rm')
    for r in range(15):
        x=111+81*r
        for k,col,num in [(-1,A,i[r]),(1,B,j[r])]:
            x1=x+17*k;y=Y(num);d.rectangle((x1-14,y,x1+14,Y(0)),col);text(x1,y-20,str(num),24,col,'mm',True)
        text(x,677,'O'+str(r+1),26)
    img.save(p/'figura9.png')
    canvas(1260,840)
    text(18,33,'Incidentes del semestre previo',30,ink,'lm',True)
    text(1230,33,'Ajuste lineal  ·  n = 15',26,gray,'rm')
    X=lambda l:100+2170*(l-.4)
    Y=lambda b:722-13*b
    for k in range(0,51,10):
        y=Y(k);line(100,y,1185,y);text(75,y,str(k),26,gray,'rm')
    for k in range(4,10):
        x=X(k/10);text(x,758,'%.1f'%(k/10),26);line(x,722,x,731,ink)
    l=v[0,:,4];b,a=np.polyfit(l,i,1)
    line(X(min(l)),Y(a+b*min(l)),X(max(l)),Y(a+b*max(l)),B,5)
    offsets=[(-16,23),(38,9),(0,-29),(0,-26),(0,30),(-26,-25),(-17,27),(-16,31),(44,14),(-45,-5),(-43,15),(33,-23),(42,8),(-37,0),(2,33)]
    for r in range(15):
        x=X(l[r]);y=Y(i[r]);dx,dy=offsets[r];dot(x,y,A,9)
        if r==14:d.ellipse((x-9,y-9,x+9,y+9),fill=A,outline="white",width=2)
        text(x+dx,y+dy,'O'+str(r+1),23,A,'mm',True)
    text(638,810,'Indicador L de enero de 2025',28,ink,'mm',True)
    img.save(p/'figura10.png')
