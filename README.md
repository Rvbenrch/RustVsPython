# Signal · Python

Esta rama conserva únicamente la implementación Python del detector, junto con el generador de datos, la especificación y los resultados compartidos.

La integración, las pruebas entre lenguajes y el banco de medición completo están en [main](https://github.com/Rvbenrch/RustVsPython/tree/main). Los resultados adjuntos se obtuvieron ejecutando ambos motores desde el commit indicado en `results/benchmark.json`.

## Ejecutar esta versión

Requiere Python 3.12 o posterior, sin dependencias externas.

```bash
python tools/generate.py data/generated/events.tsv --events 100000
python python/analyzer.py data/generated/events.tsv results-python.json
```

En Windows el ejecutable Rust lleva extensión `.exe`. Abre `panel/index.html` para explorar los resultados verificados de la comparación. El panel no ejecuta mediciones nuevas.

Consulta `docs/SPEC.md`, `docs/METHODOLOGY.md` y `docs/ARCHITECTURE.md` para conocer las reglas, las evidencias y los límites del experimento. El borrador del artículo está en `docs/article-linkedin.txt`.
