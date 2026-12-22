# Reproducción de la tesis ETMU · F

Pablo Corona Fraga | 21 de diciembre de 2026

La rama pública `tesis/etmu-consolidada` reúne el control del calendario de A, la réplica de B, la extracción del perfil y el modelo de C, la priorización de D y la evaluación de E. El programa `reproducir.py` coordina las tres modalidades de F. Los insumos y las salidas de campo pertenecen al entorno de investigación autorizado.

## Correspondencia con el anexo D

La revisión local `c07a332c0a2241fdcc24fc9c7e54ca81e38cb140` identifica la entrega académica del 21 de diciembre de 2026. Esta edición pública deriva de la rama de corpus `7e47eb7`, que incorpora la fase A. Para citar la edición pública conserve el resultado de `git rev-parse HEAD` en su copia. La demostración utiliza un perfil artificial para D. El modo de campo lee la línea base y los valores normalizados del ejemplo de la sección 6.7 desde los insumos privados. Las reglas de priorización se conservan.

## Preparación

La referencia de ejecución es CPython 3.12.14 de 64 bits en Windows. Use una copia de trabajo nueva. Abra una terminal dentro de ETMU_F. Cree el entorno con `python -m venv ../../venv`, actívelo con `..\..\venv\Scripts\Activate.ps1` en PowerShell e instale las versiones fijadas con `python -m pip install -r requirements.txt`. Se necesita acceso a las distribuciones o un directorio local de ruedas compatibles. Los binarios no se distribuyen. Para comprobar el aislamiento puede ejecutar `python -c "import sys; print(sys.prefix,sys.base_prefix)"`. Los dos directorios deben ser diferentes. Evite la opción -O. El modo de campo usa Pillow y las fuentes de la plataforma para las figuras. Las variaciones tipográficas pueden modificar los PNG.

Cada orden crea una salida nueva y guarda la bitácora dentro de ella. Cambie los nombres de salida al repetir. El programa exige un directorio externo al código, limita los hilos de cálculo y trabaja sobre una copia temporal. Si una orden falla, consulte ejecucion.log. Proteja tanto el directorio temporal como el de resultados en un entorno autorizado. Las rutas siguientes son ejemplos relativos.

## Demostración independiente

```
python reproducir.py demo --salida ../../demo
```

No requiere acceso a expedientes ni a la red. Se ejecutan las cinco baterías de pruebas, el perfil sintético en SQLite y Python, la priorización con perfiles artificiales y metas ilustrativas, y la evaluación estadística con datos sintéticos. Revise C/traza.json (L = 0.196653 a seis decimales), D/traza.json y E/estadisticos.json. La demostración del módulo D emplea E = 0.75, T = 0.25, M = 0.65 y U = 0.35. El indicador inicial es 0.847826. El control de enrolamiento obtiene una puntuación de 0.733333. Los resultados de la demostración sirven para verificar el cálculo.

## Recálculo de campo bajo convenio

```
python reproducir.py campo --datos ../../datos --tesis ../../datos/Tesis_ETMU_Etapa_B_rev.docx --panel ../../datos/measuring_likelihood_reproduction.zip --salida ../../reservado
```

Use únicamente copias autorizadas y de procedencia comprobada. Los archivos necesarios en datos son metric_registry.yaml, metric_registry_likelihood_v1.0-thesis.xlsx, recalculo_registro_v1.0-thesis.xlsx y M6_M7_estimacion_sectorial_O1_O15_2025.xlsx, además de los dos argumentos nominales. La versión B es el testigo documental de las tablas anteriores al recálculo, con posiciones específicas para el extractor. No sustituya ese documento por F. El ZIP contiene salidas y módulos del prototipo que se cotejan por huella. Los seis insumos se excluyen de esta distribución.

C extrae los agregados, contrasta el registro y recalcula el indicador. D verifica el orden histórico y genera cotejo.csv y R3.csv. Con la traza privada de C reconstruye además el ejemplo de O14 en D/traza.json. E produce las tablas 22 a 25, las figuras 8 a 10, sensibilidad y exclusiones. A.json comprueba el alcance de los cortes frente al calendario. La falta de documentos detiene esta orden. La demostración se inicia de manera explícita y jamás sustituye datos ausentes. No publique copias de este directorio, la bitácora ni sus figuras por separado.

## Réplica alternativa del corpus de abril

```
python reproducir.py corpus --abril ../../datos/reproduction_package_20260421.zip --abril2 ../../datos/reproduction_package_withNVD_20260421-4.zip --salida ../../abril
```

La operación puede tardar varios minutos. Se necesitan las dos copias de merged_corpus.csv en sus archivos originales. La huella SHA-256 esperada es 91c42f5edd3719f635a853690bb9c0ef51b6f5e656ba3640e00e0f4a00b82377. Cada ejecución parte de 27,236 narrativas de tres fuentes y retiene 27,230. Se regeneran las frases y la matriz de términos. Se verifica la equivalencia de las particiones, las submuestras, la silueta y la inercia en contraste/comparacion.json. Preserve las salidas con acceso restringido. La diferencia con las 27,254 narrativas de la corrida histórica se explica en 7.1.3. La réplica no establece qué filas cambiaron en agosto.

## Límites de reproducción y distribución

Las dependencias fijadas cubren estas tres órdenes. Los guiones históricos de fusión y agrupamiento de ETMU_B/base se conservan como referencia de procedencia. La reconstrucción completa a partir de fuentes brutas requeriría instantáneas y entornos históricos adicionales. Los cálculos nuevos se hacen con replica.py y lloyd.py. La comparación del grafo abarca SQLite y el recorrido en Python. El adaptador opcional de NetworkX no forma parte de las pruebas. ETMU-C1.1 contiene salvaguardas posteriores a la medición histórica. La regla por métrica de ETMU-D1.0 se ilustra retrospectivamente.

Antes de compartir cualquier revisión, inspeccione `git ls-files` y `git status --ignored`, compruebe origen, contenido y derechos de cada archivo nuevo, y revise el historial completo. El filtro de Git no detecta datos incrustados en código. Mantenga fuera del árbol expedientes, credenciales, copias de datos, narrativas, telemetría, libros de recálculo, resultados por organización y registros de ejecución. La difusión externa requiere comprobar las autorizaciones vigentes.
