# Arquitectura e interpretación de evidencias

```mermaid
flowchart LR
  G[Generador determinista] --> T[Telemetría normalizada TSV]
  G --> L[Etiquetas de evaluación separadas]
  T --> P[Analizador Python]
  T --> R[Analizador Rust release]
  P --> J[Resultados JSON equivalentes]
  R --> J
  J --> E[Evaluador de calidad]
  L --> E
  P --> B[Medición externa por proceso]
  R --> B
  E --> V[Panel e informe]
  B --> V
```

## Flujo interno común

1. Validación del esquema, sin interpretar comandos ni ejecutar contenido de los registros.
2. Min-heap de reordenación y marca de agua de tiempo de evento.
3. Deduplicación temporal por id y contabilidad explícita de descartes.
4. Colas de fallos de 60/300 s, contadores por IP/cuenta y mapas de multiplicidad para cardinalidades distintas.
5. Reglas individuales y estado de correlación por usuario/equipo/sesión.
6. Temporizadores de caducidad; eliminación de mapas vacíos y supresión temporal de alertas repetidas.
7. Exportación de evidencias y recursos observados por el runner.

No se hace un barrido completo del historial por cada evento normal. Sí se recorren las ventanas al construir una alerta candidata para seleccionar evidencias. Una ráfaga de fallos que sigue excediendo un umbral puede repetir ese trabajo aunque su alerta se suprima; esta versión no afirma garantías de coste constante ni rendimiento adversarial.

## Qué investigaría un analista

Una alerta D4 permite preguntar si el acceso posterior a los fallos fue legítimo. C1 añade una operación de privilegios sin aprobación en la misma sesión. C2 añade lectura de un recurso marcado como crítico. La cadena aumenta el interés de investigación, pero la confianza depende de la fiabilidad de los registros y del contexto.

Pasos de triage fuera del alcance del detector: confirmar identidad del usuario y de la sesión, contrastar autorización del cambio, validar relojes y origen de los logs, revisar los recursos accedidos y buscar corroboración independiente. No hay contención automática de cuentas ni bloqueo de IP.

## Supuestos y amenazas a la evidencia

- El generador no representa una organización real. Las fuentes comparten un reloj y esquema normalizado.
- Un id de sesión debe ser fiable y estable. Si se reutiliza indebidamente o es falsificable, la correlación puede unir operaciones distintas.
- La aprobación administrativa y la criticidad deben proceder de inventario y gestión de cambios confiables. No debe aceptarse una marca `approved` enviada por un cliente no confiable como prueba de legitimidad.
- Logs perdidos, relojes desalineados o eventos posteriores a la marca de agua reducen la cobertura. Los contadores hacen visible el descarte, pero no recuperan la evidencia perdida.
- D2/D3 son heurísticas de dispersión. Redes NAT, automatizaciones y ataques lentos pueden cambiar sustancialmente su precisión y cobertura.
- El detector procesa archivos locales y produce informes. No incluye ingesta autenticada, integridad criptográfica de logs, control de acceso multiusuario ni retención forense.

## Por qué conservar dos implementaciones

La especificación y los casos conocidos definen el comportamiento esperado. La comparación entre implementaciones detecta divergencias adicionales, pero no prueba por sí sola que ambas sean correctas: podrían compartir el mismo error conceptual. Por eso se incluyen aserciones independientes sobre umbrales, sesiones y evidencias.
