# Metodología y límites

## Pregunta

¿Qué recursos necesitan dos implementaciones equivalentes de este detector para procesar la misma telemetría normalizada?

## Procedimiento

1. Compilar Rust en release. CPython y Rust utilizan sus bibliotecas estándar; Matplotlib solo exporta resultados después.
2. Ejecutar pruebas de comportamiento y equivalencia. No medir ante fallos.
3. Generar los mismos datos, semilla 42, en bloques de 10.000 eventos; conservar SHA-256. Las etiquetas se guardan aparte y nunca se pasan a los detectores.
4. Una ejecución de calentamiento por lenguaje/tamaño, no incluida en estadísticas.
5. Cinco repeticiones por versión y tamaño, alternando el orden de lenguajes, sin paralelizar los analizadores. Cargas: 100.000, 1.000.000 y 3.000.000 de eventos.
6. Exigir identidad de todos los resultados y contabilidad de eventos correcta en cada repetición, incluida la de calentamiento.
7. Conservar ejecuciones individuales, mediana, mínimo y máximo. No interpretar cinco repeticiones como una estimación sólida de percentiles extremos.

## Medidas

- **Tiempo transcurrido:** reloj monotónico externo, desde creación de proceso hasta salida y recogida de los pequeños mensajes de diagnóstico. Incluye arranque, lectura, validación, reordenación, detección y serialización. No se fuerza fsync: escritura completada hacia el sistema operativo no significa persistencia física en disco.
- **CPU:** tiempo de usuario + sistema del hijo, con `wait4` en Unix o `GetProcessTimes` en Windows. No equivale al porcentaje de CPU total del ordenador.
- **Memoria:** máximo residente del proceso hijo. Linux `/proc/self/status: VmHWM`, convertido de KiB a bytes, y Windows `PeakWorkingSetSize`, consultados por el propio analizador tras escribir su salida. Incluye intérprete/runtime y alertas retenidas; no memoria del sistema completo ni memoria virtual reservada.
- **Throughput:** número de eventos / tiempo transcurrido.

La instrumentación externa lee los resultados del hijo después de medir. El panel, el generador y Matplotlib se ejecutan fuera del intervalo. El diagnóstico de pico de memoria añade un pequeño coste al cierre de ambos programas. Son ejecuciones de proceso único y un hilo de análisis; no se mide concurrencia, energía, consumo de GPU ni latencia online.

Documentación: [Python time](https://docs.python.org/3/library/time.html), [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html), [Microsoft process memory](https://learn.microsoft.com/en-us/windows/win32/psapi/process-memory-usage-information), [Python os.wait4](https://docs.python.org/3/library/os.html#os.wait4).

## Corrección de la instrumentación de memoria

La revisión detectó que `wait4.ru_maxrss` podía recoger un pico previo al exec heredado del proceso Python que lanza el benchmark: ambos analizadores parecían usar prácticamente la misma memoria. Esa medición se invalidó. La versión 2 del informe utiliza el máximo residente del espacio de memoria actual del hijo (`VmHWM` en Linux), conserva `wait4` únicamente para CPU y repite todas las mediciones. Una prueba de regresión infla el launcher a más de 80 MiB y exige que el pico de cada analizador vacío quede por debajo de 64 MiB. No se mezclan cifras de la instrumentación anterior con las corregidas.

`VmHWM` es una estadística del kernel y puede tener aproximación en su contabilidad; no es una medida exacta de bytes asignados por el lenguaje. Referencias: [documentación de proc del kernel Linux](https://www.kernel.org/doc/html/latest/filesystems/proc.html) y [getrusage y conservación de métricas a través de exec](https://man7.org/linux/man-pages/man2/getrusage.2.html).

## Evaluación de seguridad

Por bloque: siete alertas maliciosas esperadas (algunas pertenecen a la misma cadena), una alerta legítima esperada como falsa alarma y una etiqueta de escenario malicioso lento sin alerta. Las etiquetas usan parejas `(regla, evento disparador)`, no incidentes únicos ni clasificación de todos los eventos individuales.

TP: alertas coincidentes con etiquetas maliciosas; FP: alertas restantes; FN: etiquetas maliciosas sin alerta. Precisión=TP/(TP+FP), cobertura=TP/(TP+FN). No se calcula exactitud ni tasa de falsos positivos por evento benigno porque no hay una definición equivalente de negativos independientes. El escenario lento es una prueba de cobertura frente a intención conocida; sus seis intentos no cumplen la condición contractual de D1 y su ausencia de alerta no es un defecto del código.

Esta mezcla está diseñada para estudiar límites, por lo que las proporciones no estiman prevalencia real ni precisión de producción. El generador y las reglas proceden del mismo proyecto: falta validación independiente sobre registros públicos o reales autorizados. No se mide demora operativa de ingesta ni latencia extremo a extremo de una red.

## Factores que limitan la generalización

- Caché de archivos caliente; no es una comparación de discos ni de arranque en frío del sistema operativo.
- GitHub Actions es un entorno virtualizado, con frecuencia de CPU y competencia de recursos fuera de nuestro control. Cada par se ejecuta en el mismo job; no mezclar ejecuciones de máquinas diferentes.
- La rama, el commit medido, versiones y hashes se incluyen en el informe. Un commit posterior que solo publica datos no cambia el código que produjo las mediciones.
- El contrato es igual, pero las implementaciones usan estructuras e idioms de cada lenguaje. El parser Python utiliza expresiones regulares de la biblioteca estándar y Rust valida bytes nativos. No hay aislamiento del coste de cada fase ni comparación con NumPy, pandas, extensiones externas, PyPy o versiones ajustadas manualmente.
- Los datos contienen mayoritariamente logins normales y bloques repetibles. Aumentar el volumen no prueba todas las distribuciones, cardinalidades, ráfagas o tasas de alerta.
- Ventanas y TTL limitan el tiempo de retención, **no una cantidad fija de memoria**: una ráfaga con el mismo timestamp puede aumentar mucho el buffer. Se conservan las alertas hasta exportarlas. No hay garantías de resistencia a agotamiento de recursos ni soporte de producción.
- Los registros ya están normalizados. Aprobación y criticidad requieren un origen fiable; un atacante que controle esa telemetría puede afectar a las reglas.

## Revisión antes de publicar

Confirmar workflow en verde, `complete=true`, igualdad de hashes entre lenguajes en cada carga, contadores consistentes y cifras del artículo derivadas del informe. Revisar rangos amplios o escalado inesperado antes de atribuir causas. Evitar extrapolar resultados de esta carga a todos los usos de Python y Rust.
