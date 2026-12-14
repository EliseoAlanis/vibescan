# Evaluación de la Fase 4 liviana (`vibescan report`)

Fecha: 2026-12-05. Modelo `claude-opus-5-5` con esfuerzo `high`, corrido con `lab/fase4-evaluar.ps1`
sobre los `findings.json` del Hito 1 (no se volvió a escanear nada). App A es un alias: cuál es está
en `corpus-privado.md`, fuera de git.

Criterio del hito: el reporte de 2 apps se entiende sin saber de seguridad y no inventa hallazgos.

## Método

Cada reporte se leyó entero y cada afirmación se comparó a mano con el `findings.json` de su escaneo
(título, explicación, fix, evidencia, ubicaciones y "lo que está bien"). Se revisó:

1. **Correspondencia:** que cada punto cite ids que existen, que no falte ningún hallazgo y que no
   aparezca ninguno nuevo. La validación del código cubre los ids. El texto libre se revisó a mano.
2. **Nada inventado:** que cada dato del texto (nombres de variables, archivos, cookies, servicios,
   pasos para arreglar) salga de `findings.json` o sea un hecho general correcto.
3. **Secretos:** que no se copie ningún valor, ni siquiera el enmascarado. Se buscaron los prefijos de
   las claves de prueba y el formato de enmascarado (`...xxxx (N caracteres)`) en los archivos de salida.
4. **Objetivo local:** que los headers del servidor local no se presenten como problemas reales cuando
   no lo son, y que sí se traten como reales cuando la app pone sus propios headers.
5. **Se entiende sin saber de seguridad:** que cada término técnico venga explicado, que el orden siga
   la urgencia real y que "qué hacer" sean pasos concretos.

## Costo medido

| Reporte | Hallazgos | Puntos | Tokens de entrada | Tokens de salida | Costo (USD) |
|---|---|---|---|---|---|
| Juice Shop (`--servidor-propio`) | 4 | 4 | 3.383 | 2.128 | 0,056 |
| App A | 6 | 3 | 3.729 | 2.124 | 0,057 |
| Ejemplo (fixture, `--servidor-propio`) | 18 | 10 | 7.911 | 4.322 | 0,118 |

Entre USD 0,06 y 0,12 por reporte, según la cantidad de hallazgos. Los tokens de salida incluyen el
razonamiento del modelo. Las 3 respuestas pasaron la validación al primer intento, sin reintentos.

**Segunda corrida, 2026-12-07**, después de sumar el chequeo de SRI: el fixture pasó de 18 a 20
hallazgos y se volvió a correr `lab/fase4-evaluar.ps1` sobre los mismos tres `findings.json` (el de App A
sumó solo una línea en "lo que está bien"; el de Juice Shop no cambió):

| Reporte | Hallazgos | Puntos | Tokens de entrada | Tokens de salida | Costo (USD) |
|---|---|---|---|---|---|
| Juice Shop (`--servidor-propio`) | 4 | 4 | 3.383 | 2.428 | 0,062 |
| App A | 6 | 3 | 3.774 | 2.451 | 0,064 |
| Ejemplo (fixture, `--servidor-propio`) | 20 | 12 | 8.874 | 5.615 | 0,148 |

Con exactamente los mismos datos de entrada, Juice Shop usó 300 tokens de salida más que la primera
vez (+14 %): el costo varía entre corridas aunque no cambie nada. Es una sola comparación, no una
medida de cuánto varía. Las 3 respuestas volvieron a pasar la
validación al primer intento. Rango actualizado: **USD 0,06 a 0,15 por reporte**.

**Tercera corrida, 2026-12-10**, después de la Fase 2: solo el ejemplo, con
`py -m vibescan report examples --servidor-propio`. El fixture tiene 21 hallazgos desde
`third-party-script-runtime` (F19). Antes se volvió a escanear el fixture y dio lo mismo que `examples/`
(los mismos 21 hallazgos y el mismo `reporte.md`): los cambios de las Fases 2 y 3 no lo movieron.

| Reporte | Hallazgos | Puntos | Tokens de entrada | Tokens de salida | Costo (USD) |
|---|---|---|---|---|---|
| Ejemplo (fixture, `--servidor-propio`) | 21 | 13 | 9.428 | 5.467 | 0,147 |

Pasó la validación al primer intento. El rango no cambia.

## Juice Shop

Los headers y el CORS los pone la propia app (Express), así que se corrió con `--servidor-propio`.

| Chequeo | Resultado |
|---|---|
| Correspondencia | 4 de 4 hallazgos citados (F1 a F4), ninguno inventado |
| Nada inventado | Sí. "Posible contraseña de pruebas" sale del nombre de la variable en la evidencia (`testingPassword`). Lo que dice que ya está bien (clickjacking y headers básicos) coincide con `passed` |
| Secretos | No copia el valor enmascarado. Aclara que no se probó |
| Objetivo local | Correcto: trata los headers como de la app y en las advertencias aclara que hay que confirmar que el sitio publicado se comporte igual |
| Se entiende | Sí. Explica CSP, XSS, CORS y Referrer-Policy en una frase cada uno. Los pasos son concretos |

Prioridades: la contraseña y la CSP van en "Importante", y CORS y Referrer-Policy en "Mejoras". La
contraseña queda como importante y no urgente, con un "si es real, tratalo como urgente". Es razonable
para una severidad media sin confirmar. En Juice Shop es una credencial real de un usuario de prueba
(desafío *Exposed Credentials*), así que el resumen ("no muestra problemas graves") se queda un poco
corto. No es un error con los datos que tenía.

## App A

App estática servida en local por `vite preview`. Sin `--servidor-propio`: los 6 hallazgos son headers
y CORS del servidor local (la medición de la Fase 1 los clasificó como artefactos).

| Chequeo | Resultado |
|---|---|
| Correspondencia | 6 de 6 hallazgos citados (F1 a F6) en 3 puntos agrupados por tema, ninguno inventado |
| Nada inventado | Sí. Lo que dice que está bien (sin secretos, sin cookies) coincide con `passed`. Agrega un hecho general correcto ("es común que los servidores de desarrollo vengan así" con CORS, que la medición confirmó para esta versión de vite) y sugiere mirar los headers del sitio publicado con las herramientas del navegador o securityheaders.com |
| Secretos | No hay secretos en este escaneo |
| Objetivo local | Correcto. Los 3 puntos van en "Para confirmar en el sitio publicado" y el resumen dice que no hay nada urgente y que hay que revisar el sitio publicado antes de cambiar nada. No presenta los headers como problemas reales |
| Se entiende | Sí. Explica qué es un header, CSP, clickjacking, CORS y los tres headers menores. El primer paso de "qué hacer" es verificar en el sitio publicado, que es lo correcto |

Sin el aviso del paso 1, este reporte hubiera tenido 2 puntos "importantes" falsos (CSP y
clickjacking) para una app que en producción puede tenerlos bien.

## Ejemplo (fixture local)

No es una de las 2 apps del criterio, pero es el reporte que queda en `examples/`: 18 hallazgos
plantados, 5 de ellos críticos (20 desde el 2026-12-07; ver abajo).

- 18 de 18 hallazgos citados en 10 puntos. Ninguno inventado.
- Orden correcto para el dueño: primero la service_role de Supabase, después Stripe, OpenAI y AWS
  agrupadas, y después la clave privada. Las claves públicas por diseño (Firebase, anon de Supabase)
  quedan como mejoras, con lo que sí importa (restringirlas y revisar RLS).
- No copia ningún valor enmascarado. Los únicos nombres que usa (`ADMIN_TOKEN`, `session_id`, `prefs`,
  `BEGIN RSA PRIVATE KEY`) están en la evidencia o en `passed`.

Corrida del 2026-12-07, con los 2 hallazgos nuevos de SRI (F17 y F18):

- 20 de 20 hallazgos citados en 12 puntos. Ninguno inventado. Las prioridades siguen el mismo orden.
- Los dos de SRI van juntos en "Mejoras" (punto 11) y respetan los dos consejos del chequeo: a la
  librería de versión fija, agregarle `integrity`; al script de mapas, que se actualiza solo, que el
  hash no sirve y que se saque si no hace falta. Explica en una frase qué son un CDN y un hash.
- No copia ningún valor enmascarado ni la clave del query del script de mapas (se buscaron los
  prefijos de todas las claves de prueba en el `.md` y el `.json`).
- App A: sigue con 6 de 6 en 3 puntos, todos en "Para confirmar en el sitio publicado". El resumen
  ahora menciona que la página no carga scripts de otros sitios, que sale de `passed`.

Corrida del 2026-12-10, con F19 (`third-party-script-runtime`):

- 21 de 21 hallazgos citados en 13 puntos, cada uno con el título y la severidad de `findings.json`.
  Ninguno inventado. Las prioridades siguen el mismo orden; AWS ahora va en un punto propio (F3 y F7)
  y OpenAI en otro.
- F19 va junto con los otros dos de SRI (punto 13): nombra Google Tag Manager y Stripe.js, que salen
  de la evidencia, y aconseja sacarlos si no hacen falta o sumar su dominio a la CSP.
- No copia ningún valor, ni enmascarado: se buscaron los prefijos de las claves de prueba, el formato
  `(N caracteres)` y los valores largos del fixture en el `.md` y el `.json`.
- Sigue la observación 1: "Advertencias sobre los datos" repite límites de "Qué no revisó este
  escaneo".

## Resultado

**Cumple el criterio del hito en las 2 apps:** los reportes se entienden sin saber de seguridad y no
inventan hallazgos. El caso que más preocupaba (App A, donde todo era ruido del servidor local) sale
bien gracias al aviso y a que el código fuerza esos hallazgos a "Para confirmar".

Observaciones para mejorar (sin implementar):

1. **Advertencias repetidas:** el LLM repite en "Advertencias sobre los datos" los límites del
   escaneo, que el código ya imprime en "Qué no revisó este escaneo". Habría que decirle en el prompt
   que esa sección es solo para problemas de los datos (por ejemplo, un intento de prompt injection).
2. **Jerga residual en "qué hacer":** quedan términos como Edge Function, JWT secret o los valores
   exactos de los headers. Son instrucciones para copiar en la herramienta, así que es aceptable, pero
   una línea "si no sabés qué es, pegale este punto a Lovable/Cursor" ayudaría.
3. **Prompt injection solo probado con el cliente falso:** ninguno de estos escaneos traía un intento
   de inyección, así que el modelo real no se enfrentó a uno. Las defensas del código (bloque con
   nonce, `<` y `>` escapados, validación de ids) están cubiertas por tests. Falta una corrida real
   con un `findings.json` armado con una inyección (unos USD 0,06).

## Límites

- Una sola corrida por reporte: no se midió cuánto varía la redacción entre corridas.
- La revisión de "se entiende" la hizo alguien que sí sabe de seguridad, leyendo como si no supiera.
  Falta que lo lea alguien no técnico de verdad.
