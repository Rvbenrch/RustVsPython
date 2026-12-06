"""Generate every public figure and article value from verified raw measurements."""
import csv
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]


def main():
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    report=json.loads((ROOT/'results/benchmark.json').read_text())
    demo=json.loads((ROOT/'results/demo.json').read_text())
    if not report.get('complete'):raise ValueError('incomplete benchmark')
    sizes=[d['events'] for d in report['datasets']]
    summary={(s['events'],s['language']):s for s in report['summary']}
    with (ROOT/'results/runs.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=report['runs'][0].keys());writer.writeheader();writer.writerows(report['runs'])
    plt.rcParams.update({'font.size':11,'axes.spines.top':False,'axes.spines.right':False,'svg.fonttype':'none'})
    for metric,title,unit,scale in [('wall_s','Tiempo de ejecución','Segundos',1),('cpu_s','Trabajo de CPU','Segundos de CPU',1),('peak_rss_bytes','Memoria residente máxima','MiB',1/1048576)]:
        fig,ax=plt.subplots(figsize=(10,5.5),layout='constrained')
        fig.get_layout_engine().set(rect=(0,0.06,1,0.94))
        for offset,language,color in [(-.19,'python','#276cbd'),(.19,'rust','#cc642e')]:
            data=[summary[n,language][metric] for n in sizes]
            y=[s['median']*scale for s in data]
            low=[(s['median']-s['min'])*scale for s in data];high=[(s['max']-s['median'])*scale for s in data]
            bars=ax.bar([i+offset for i in range(len(sizes))],y,.36,label=language.title(),color=color,yerr=[low,high],capsize=4)
            ax.bar_label(bars,labels=[f'{v:.2f}' for v in y],padding=9)
        ax.set_xticks(range(len(sizes)),[f'{n/1000000:g} M' for n in sizes]);ax.set_xlabel('Eventos analizados');ax.set_ylabel(unit);ax.set_ylim(0,ax.get_ylim()[1]*1.18)
        ax.set_title(title+' · Python vs. Rust',loc='left',fontweight='bold',pad=18);ax.legend();ax.grid(axis='y',alpha=.15);ax.set_axisbelow(True)
        fig.text(.01,.005,f"Medianas y rango mín.–máx. · {report['methodology']['repeats']} repeticiones · {report['environment']['runner']} · caché caliente",fontsize=9,color='#555555')
        fig.savefig(ROOT/f'results/{metric}.svg');plt.close(fig)
    (ROOT/'panel/data.js').write_text('window.EXPERIMENT = '+json.dumps({'benchmark':report,'demo':demo},ensure_ascii=False)+';\n',encoding='utf-8')
    largest=sizes[-1];py=summary[largest,'python'];rs=summary[largest,'rust'];q=report['datasets'][-1]['quality']
    lines=[]
    for n in sizes:
        a,b=summary[n,'python'],summary[n,'rust']
        lines.append(f"{n:,} eventos: Python {a['wall_s']['median']:.3f} s; Rust {b['wall_s']['median']:.3f} s. Cociente de tiempos Python/Rust: {a['wall_s']['median']/b['wall_s']['median']:.2f}.")
    article=f'''¿La era de Rust significa el fin de Python? Lo puse a prueba con tres millones de eventos

¿Estamos ante la era de Rust y el principio del fin de Python?

Quise llevar esa pregunta a un caso concreto: construir el mismo motor de detección de actividad sospechosa en ambos lenguajes y medir qué ocurre al procesar millones de eventos. En esta prueba, Python tardó unas {py['wall_s']['median']/rs['wall_s']['median']:.2f} veces lo que tardó Rust. La diferencia es clara; lo que permite concluir merece más cuidado.

QUÉ DIJO ELON MUSK

En abril de 2023, Bojan Tunguz publicó que la inteligencia artificial general se construiría con Python. Musk respondió con una sola palabra: «Rust». El intercambio está recogido y enlazado en la crónica de Kiran Krishna P citada al final. Era una apuesta sobre la futura AGI, no una demostración de que Python fuera a desaparecer.

¿TENÍA RAZÓN?

Para nuestro detector, cuando el criterio es tiempo y memoria, los resultados favorecen a Rust. Pero esta aplicación analiza eventos de seguridad: no entrena un modelo ni construye una AGI. Por tanto, el benchmark respalda la elección de Rust en este caso y deja sin resolver la afirmación original de Musk. Tampoco mide si una migración compensa su coste de desarrollo y mantenimiento.

Construí dos implementaciones de un motor de detección: una en CPython y otra en Rust. Ambas consumen el mismo archivo TSV normalizado, aplican cinco detecciones individuales y dos correlaciones temporales, y generan alertas con los identificadores de los eventos que las sustentan.

El caso central enlaza fallos de autenticación, un acceso posterior, una elevación de privilegios sin aprobación y una lectura de un recurso crítico. La correlación exige coincidencia de usuario, equipo y sesión. Esto aporta evidencias para investigar; no confirma por sí solo una intrusión.

CÓMO LO MEDÍ

{report['environment']['runner']}; {report['environment']['cpu']}; {report['environment']['logical_cpus']} CPU lógicas.
Python: {report['environment']['python'].splitlines()[0]}
Rust: {report['environment']['rust']}
Commit medido: {report['environment']['commit']}

Rust compilado en release, ejecución con un hilo, una ejecución de calentamiento por lenguaje y tamaño y cinco repeticiones medidas. Alterné el orden de los lenguajes. El tiempo incluye arranque, lectura, validación, reordenación, detección, serialización y salida. La generación de datos y la compilación quedan fuera. Los archivos se leen con la caché del sistema caliente. El entorno virtualizado puede introducir variación y no representa el ordenador local de desarrollo.

RESULTADOS

{chr(10).join(lines)}

Para {largest:,} eventos, la mediana de CPU fue {py['cpu_s']['median']:.3f} s en Python y {rs['cpu_s']['median']:.3f} s en Rust. La mediana del pico de memoria residente fue {py['peak_rss_bytes']['median']/1048576:.2f} MiB y {rs['peak_rss_bytes']['median']/1048576:.2f} MiB, respectivamente. El repositorio incluye las ejecuciones individuales y gráficos con el mínimo y el máximo.

ANTES DE COMPARAR VELOCIDAD, COMPROBÉ EL COMPORTAMIENTO

Las pruebas cubren ventanas temporales, duplicados, eventos tardíos, separación entre sesiones, actividad aprobada y equivalencia con datos aleatorios. En todas las ejecuciones del benchmark exigí coincidencia exacta del JSON normalizado, incluidos alertas, evidencias y contadores. Los hashes de los datos y del código están registrados.

SEGURIDAD: TAMBIÉN MEDÍ LOS ERRORES

En el mayor conjunto hubo {q['tp']} alertas coincidentes con etiquetas maliciosas, {q['fp']} falsas alarmas y {q['fn']} etiquetas maliciosas sin alerta. La precisión fue {q['precision']:.1%} y la cobertura {q['recall']:.1%}. Son métricas por pareja regla/evento, no por incidente independiente: una misma cadena puede producir varias alertas relacionadas.

Los datos son sintéticos. Incluyen un usuario legítimo que se equivoca repetidamente y un escenario de intentos lentos que no alcanza el umbral de nuestra regla. Ese último caso mide una limitación frente a la intención del atacante, no un fallo de implementación de la regla. No hay contraseñas en los registros: la dispersión de fallos entre cuentas solo es compatible con password spraying, no demuestra que se haya reutilizado una contraseña.

QUÉ PERMITEN CONCLUIR ESTAS PRUEBAS

Los resultados describen estas implementaciones, esta carga y este entorno. La validación y el procesamiento de texto forman parte del coste medido. No son un multiplicador universal entre lenguajes, una comparación con Python vectorizado ni una evaluación de un SIEM de producción. La memoria incluye el intérprete o runtime y las alertas conservadas para exportarlas; el estado temporal caduca, pero la salida puede crecer.

¿Significa esto que Python está condenado a desaparecer? Este experimento no permite sostenerlo. Sí muestra que, para este detector y esta carga, la implementación en Rust necesitó menos tiempo y memoria. Elegir un lenguaje también exige evaluar los requisitos del proyecto, sus dependencias y el coste de desarrollo y mantenimiento; esas dimensiones no se han medido aquí.

La pregunta que me llevo es qué partes de una aplicación justifican priorizar rendimiento y control de recursos, y con qué evidencia tomamos esa decisión.

Código, metodología, datos regenerables, panel local y resultados:
https://github.com/Rvbenrch/RustVsPython

Referencias conceptuales:
https://attack.mitre.org/techniques/T1110/
https://attack.mitre.org/techniques/T1110/003/
https://attack.mitre.org/techniques/T1078/

¿POR QUÉ RUST FUE MÁS RÁPIDO EN ESTA PRUEBA?

1. La lógica del detector se ejecuta de forma diferente.

Rust compila el bucle de análisis y las reglas a código máquina. CPython 3.12 compila el código Python a bytecode que ejecuta su intérprete. Al repetir millones de veces decisiones, llamadas y actualizaciones de estado, el coste del intérprete y de las operaciones dinámicas puede acumularse. Algunas operaciones de nuestra versión Python, como las expresiones regulares, ya se ejecutan mediante componentes nativos; no todo el trabajo ocurre en bytecode.

2. Los datos tienen una representación distinta.

CPython representa los valores como objetos con información de tipo y gestión de referencias. Rust utiliza aquí contadores y estructuras con tipos conocidos al compilar. Esto puede reducir comprobaciones dinámicas, indirecciones y trabajo de gestión de objetos. La menor memoria medida incluye también el coste de cargar el intérprete: no demuestra por sí sola que cada estructura de Rust sea más eficiente.

3. La compilación release puede optimizar el recorrido completo.

El compilador de Rust puede integrar llamadas, simplificar operaciones y optimizar bucles cuando dispone de información suficiente. Python también incorpora optimizaciones, pero su intérprete no transforma toda nuestra lógica de aplicación en un ejecutable nativo equivalente. El perfil release es relevante: una compilación de desarrollo daría una comparación diferente.

4. No es simplemente «Rust no tiene recolector de basura».

Rust gestiona estos recursos mediante propiedad y liberación al terminar su vida útil. CPython utiliza principalmente conteo de referencias y un recolector adicional para ciclos. Esa diferencia importa para la gestión de memoria, pero no hemos medido cuánto tiempo de esta prueba corresponde a ella. Tampoco fue una ventaja de paralelismo: ambos analizadores utilizaron un hilo.

Estos mecanismos ayudan a interpretar el resultado; no atribuyen porcentajes de la mejora. Las implementaciones también eligen estrategias diferentes: Python filtra las evidencias de la ventana y después toma las últimas; Rust recorre desde el final y se detiene al reunir suficientes. Comparten reglas y resultados, pero no realizan exactamente las mismas operaciones internas. Para separar el coste del intérprete, el parsing, las asignaciones y esas decisiones necesitaríamos un perfilador y pruebas por fase. El resultado actual compara estas dos implementaciones completas, no aísla un efecto puro del lenguaje.

Fuentes del contexto y de esta explicación:
Intercambio original enlazado por la crónica: https://x.com/elonmusk/status/1649603943033450496
Crónica que recoge el intercambio: https://kirankrishnapofficial.medium.com/elon-musk-said-one-word-rust-now-ais-engine-room-is-moving-there-47ab788f01fc
Bytecode en CPython: https://docs.python.org/3.12/glossary.html#term-bytecode
Objetos y referencias: https://docs.python.org/3.12/c-api/intro.html#objects-types-and-reference-counts
Compilación release: https://doc.rust-lang.org/cargo/reference/profiles.html#release
Propiedad en Rust: https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html

#Python #Rust #Ciberseguridad #BlueTeam #Benchmarking
'''
    (ROOT/'docs/article-linkedin.txt').write_text(article,encoding='utf-8')
    print('Figures, CSV, panel data and article generated from verified results.')


if __name__=='__main__':main()
