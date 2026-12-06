# Signal · Rust

Esta rama conserva únicamente la implementación Rust del detector, junto con el generador de datos, la especificación y los resultados compartidos.

La integración, las pruebas entre lenguajes y el banco de medición completo están en [main](https://github.com/Rvbenrch/RustVsPython/tree/main). Los resultados adjuntos se obtuvieron ejecutando ambos motores desde el commit indicado en `results/benchmark.json`.

## Ejecutar esta versión

Compila con `cargo build --release --manifest-path rust/Cargo.toml`. En Windows con GNU puedes utilizar `tools/build-rust.ps1`.

```bash
python tools/generate.py data/generated/events.tsv --events 100000
./rust/target/release/security-analyzer data/generated/events.tsv results-rust.json
```

En Windows el ejecutable Rust lleva extensión `.exe`. Abre `panel/index.html` para explorar los resultados verificados de la comparación. El panel no ejecuta mediciones nuevas.

Consulta `docs/SPEC.md`, `docs/METHODOLOGY.md` y `docs/ARCHITECTURE.md` para conocer las reglas, las evidencias y los límites del experimento. El borrador del artículo está en `docs/article-linkedin.txt`.
