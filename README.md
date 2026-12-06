# Signal · RustVsPython

Motor de detección de actividad sospechosa implementado en **CPython y Rust**, con un contrato común, evaluación sintética y mediciones reproducibles de tiempo, CPU y memoria.

Analiza telemetría normalizada de autenticación, endpoint y web. Reconstruye una secuencia de fallos → acceso → privilegios → lectura crítica, con evidencias por identificador de evento. No ejecuta ataques ni se conecta a sistemas externos.

## Qué incluye

- Cinco detecciones y dos correlaciones; ventanas temporales, deduplicación, reordenación y caducidad.
- Dos ejecutables funcionalmente equivalentes, sin dependencias externas de análisis.
- Generador determinista y etiquetas separadas, incluyendo falsos positivos y un punto ciego deliberado.
- Pruebas de comportamiento conocido y comparación exacta de resultados entre lenguajes.
- Benchmark automatizado, cinco repeticiones por lenguaje y tamaño, archivos originales y gráficos.
- Panel local sin instalación, con investigación de incidentes y comparación de rendimiento.
- Borrador del artículo generado a partir de las mediciones, en `docs/article-linkedin.txt`.

## Gráficos del experimento

![Tiempo de ejecución](results/wall_s.svg)

![Memoria residente máxima](results/peak_rss_bytes.svg)

Los valores proceden del informe verificado en `results/benchmark.json`. El panel permite explorar las mismas mediciones y sus límites.

## Ejecutar

Requisitos: Python 3.12+, Rust estable y Git. Solo el exportador de gráficos necesita Matplotlib.

```bash
cargo build --release --manifest-path rust/Cargo.toml
python -m unittest discover -s tests -v
python tools/generate.py data/generated/events.tsv --events 100000
python python/analyzer.py data/generated/events.tsv results-python.json
./rust/target/release/security-analyzer data/generated/events.tsv results-rust.json
python tools/benchmark.py --sizes 100000 1000000 3000000 --repeats 5
python -m pip install -r requirements-report.txt
python tools/publish_results.py
```

En Windows el ejecutable termina en `.exe`. Con el toolchain MSVC se necesitan las herramientas de C++ de Visual Studio. Alternativa con GNU y el enlazador LLD incluido:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
./tools/build-rust.ps1
```

El benchmark de Windows consulta `rustc +stable-gnu`; las instrucciones anteriores seleccionan ese compilador. El de Unix utiliza el `rustc` activo. Una política de control de aplicaciones puede impedir ejecutar binarios locales aunque compilen: no es un fallo del detector. Los resultados de CI, si están disponibles, se obtienen en Linux virtualizado y **no representan el ordenador local de desarrollo**.

## Abrir el panel

Abre `panel/index.html` directamente en un navegador: sus datos verificados se empaquetan en `panel/data.js`, sin peticiones de red. También puedes servir el repositorio:

```bash
python -m http.server 8080 --bind 127.0.0.1
```

Visita `http://127.0.0.1:8080/panel/`. El panel no ejecuta benchmarks: visualiza resultados guardados, para no interferir en las mediciones. La secuencia animada es una reproducción explicativa.

## Resultados y trazabilidad

`results/benchmark.json` contiene el entorno, el commit y hashes del código medido, hashes de datos, ejecuciones individuales, medianas y extremos. `results/runs.csv` facilita un análisis independiente. Los SVG muestran los rangos mínimo–máximo. `results/validation.txt` conserva las pruebas realizadas en CI.

El workflow de GitHub Actions compila, prueba, mide y publica estos archivos únicamente si todas las comprobaciones pasan. Los datasets grandes y las salidas por ejecución se regeneran, no se incorporan al historial.

Ramas: `main` integra el experimento completo; `python` y `rust` conservan la implementación correspondiente junto a la especificación común. La integración permite probar ambas juntas y evita comparar versiones incompatibles.

## Interpretación

La comparación cubre **estas implementaciones y cargas**, incluyendo validación y parsing de texto. No es una comparación universal de lenguajes ni con Python vectorizado. La eficacia se mide con etiquetas sintéticas por regla/evento; no sustituye una evaluación con telemetría real. La salida almacenada puede crecer aunque el estado temporal caduque.

Consulta [especificación](docs/SPEC.md) y [metodología y límites](docs/METHODOLOGY.md).
