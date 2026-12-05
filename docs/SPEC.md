# Contrato de detección · versión 1

## Entrada

TSV ASCII, cabecera exacta:

```text
id ts source action ip user host session critical approved
```

Las separaciones reales son tabuladores. `id`: entero positivo de hasta 15 dígitos, único durante 600 segundos de tiempo de evento; `ts`: segundos enteros no negativos, hasta 15 dígitos. El resto de campos no puede estar vacío: ASCII alfanumérico o `._:-`. `critical` y `approved` son `0` o `1`. IP es un identificador de origen normalizado, sin resolución DNS ni geolocalización.

Combinaciones válidas: `auth/fail`, `auth/login`, `endpoint/privilege`, `web/read`. Son tres fuentes lógicas en un archivo común: esta versión no incluye conectores nativos a Windows, Linux ni SIEM. Criticidad y aprobación son contexto de confianza suministrado por el normalizador; no las infiere el motor.

Cabecera incorrecta o error de lectura: ejecución fallida. Filas con esquema incorrecto: contador `malformed`. No se conservan los contenidos inválidos; es un descarte contabilizado, no una cuarentena forense. UTF-8 no ASCII en campos no está soportado.

## Orden, duplicados y ventanas

Buffer de reordenación de 5 segundos. La marca de agua es el máximo timestamp válido observado menos 5; se emiten eventos con timestamp menor o igual a esa marca. Un evento que llega después de que su timestamp ya haya sido cerrado (`ts <= watermark` anterior) se descarta como `late`. Al terminar el archivo se vacía el buffer. Desempate: timestamp, id numérico y campos en orden lexicográfico.

La deduplicación usa id, conserva el primer evento procesado y caduca a los 600 segundos. Conflictos con el mismo id se cuentan también como duplicado; ids reutilizados después del TTL pueden volver a procesarse. Las ventanas incluyen ambos extremos: un evento de t=0 cuenta en t=60 y deja de contar en t=61 para una ventana de 60 s.

Cada alerta se suprime para la misma regla/entidad durante 600 segundos inclusivos. El motor mantiene contadores de multiplicidad para que varias repeticiones de un usuario/IP no se confundan con entidades distintas. Los mapas vacíos y el estado caducado se eliminan.

## Reglas

| ID | Condición | Entidad de supresión | Evidencias |
|---|---|---|---|
| D1 | ≥20 fallos de la misma IP y usuario en 60 s | IP/usuario | Últimos 20 fallos |
| D2 | Una IP falla contra ≥10 usuarios distintos en 300 s | IP | Hasta 20 últimos fallos |
| D3 | Un usuario recibe fallos de ≥10 IP distintas en 300 s | usuario | Hasta 20 últimos fallos |
| D4 | Login tras ≥10 fallos de esa IP/usuario en 300 s | IP/usuario | Últimos 10 fallos y login |
| D5 | Lectura con critical=1 y approved=0 | usuario/equipo | Lectura |
| C1 | Privilege sin aprobación hasta 600 s después de un login D4 | usuario/equipo/sesión | Login y privilegio |
| C2 | Lectura D5 después de C1 dentro del TTL del login | usuario/equipo/sesión | Login, privilegio y lectura |

Una autenticación que cumple D4 abre/refresca estado de sesión aunque su alerta D4 esté suprimida por cooldown. C1 actualiza el privilegio más reciente; C2 referencia ese evento. El plazo de la cadena siempre se cuenta desde el login, no se prolonga por actividad posterior. No hay correlación solo por proximidad temporal: usuario, host y sesión deben coincidir.

Se evalúan las reglas en orden determinista: D1/D2/D3 para fallos, D4 para login, C1 para privilege, D5/C2 para read. La etiqueta de recurso crítico eleva el interés de C2; no se calcula un score probabilístico de riesgo. C1/C2 son hipótesis para investigar.

## Salida

JSON con `schema`, contadores, `max_state` y `alerts`. Cada alerta contiene regla, timestamp, evento disparador, usuario, IP, host, sesión e ids de evidencia. `max_state` suma las entradas en seen, las dos colas de fallos, sesiones y cooldowns; **no es una medida de bytes ni cuenta todos los objetos**.

Identidad de resultados: comparar JSON parseado, no bytes de serialización. El benchmark exige igualdad completa y calcula SHA-256 sobre JSON canónico.

## Referencias y alcance de seguridad

- [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/): marco conceptual para intentos de adivinación.
- [T1110.003](https://attack.mitre.org/techniques/T1110/003/): password spraying. D2 solo observa dispersión entre cuentas; sin contraseñas no confirma reutilización de una contraseña.
- [T1078](https://attack.mitre.org/techniques/T1078/): abuso de cuentas válidas; un login exitoso por sí solo no demuestra ese abuso.

Estas asociaciones son orientativas, no una certificación ni cobertura completa de técnicas ATT&CK.
