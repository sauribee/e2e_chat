# Plan del informe y de las diapositivas

Plan del paso Santiago 18: el informe completo y todas las diapositivas. Aprobado el 15 de diciembre de 2026 con los cuatro opcionales. La presentación es el **16 de diciembre de 2026**: dura $25$ minutos, $10$ de diapositivas y $15$ de demostración en vivo con todas las aplicaciones. Por eso las diapositivas se hicieron primero y el informe después.

Lo que debe cubrir cada parte viene del maestro (secciones 10.1 a 10.4), de la sección 15 del plan de Daniel, de la 13 del de Juan y de la 18 del de Santiago.

## Lo común a los dos

- **Carpetas y nombres**: `docs/informe/Informe - Chat_E2E.tex` y su `.pdf`; `docs/presentacion/Presentación - Chat_E2E.tex`, su `.pdf` y el guion del orador. Solo entran al repositorio los fuentes, los PDF y el guion: se compila en otra carpeta y se copia el resultado.
- **Portadas**: autores por primer apellido, Juan Miguel Páez Tatis, Daniel Restrepo Diaz y Santiago Uribe Echavarria; sin el nombre del docente; fecha, 16 de diciembre de 2026.
- **Una sola fuente por cifra**: el número de pruebas sale de `pytest`; la tabla del robo, de `ensayo/attack_log.jsonl`; lo de la captura, de `ensayo/captura.pcapng` leída con tshark; los parámetros ($5200$ vueltas, `MAX_SKIP`, las `info` de HKDF), del código. Ninguna se copia de los planes.
- **«Clave», no «llave»**: es la palabra de los planes, del código y del panel que se proyecta.
- **Sin remisiones a las notas de Santiago**: el profesor no tiene su numeración. Se citan las especificaciones de Signal, los RFC, el artículo de Cohn-Gordon, Cremers y Garratt y el libro de Aumasson.
- **Estilo**: Palatino con Euler, fracciones sin barra, `\bm`, sin comillas, «solo» sin tilde, viñetas $\diamond$ y ningún inciso entre rayas.
- **Notación de los planes**: $IK_A$, $SPK_B$, $OPK_B$, $EK_A$, $DH_1$ a $DH_4$, $SK$, $RK$, $CK$ y $MK$; la doble identidad de la desviación D1 ($IK^{dh}$ e $IK^{sig}$) se explica una vez.

## El informe

Con el estilo del informe del proyecto del cociente de Rayleigh de Análisis numérico: `article` a 11 pt en carta, títulos en azul, encabezado con `fancyhdr`, título centrado con resumen y palabras clave, cajas `clave` y `alerta`, `booktabs`, `\cref` en español, `amsthm` y `thebibliography`. **Cinco páginas como máximo, referencias incluidas**: las demostraciones pasan a ideas de la prueba. Después, a pedido de Santiago, **tres páginas como máximo** (ver el cierre).

| Sección | Contenido |
|---|---|
| Título, resumen y palabras clave | Autores, curso y fecha; un resumen de unas $120$ palabras |
| 1. Introducción y modelo de amenaza | El cartero y los tres problemas; Eve es el servidor y el adversario; el robo del estado de Bob; lo que queda fuera; las variantes A y B del proyecto 17 |
| 2. X3DH y números de seguridad | Las claves de cada parte, con D1 y D4; $SK$; el papel de cada $DH_i$; la firma de la preclave; sin preclave de un solo uso; la negabilidad; el intermediario y los números de seguridad. Figura: el esquema de X3DH con Eve en medio |
| 3. Doble trinquete y sobre del mensaje | `KDF_RK` y `KDF_CK`; las dos propiedades con su idea de la prueba; los mensajes desordenados y su coste; AES-GCM con el encabezado como dato asociado, D2, D3 y la regla R1. Figura (O1): las cadenas del trinquete |
| 4. Arquitectura e implementación | Los tres computadores; las capas; el protocolo y los dos registros; R1 a R3 y el guardado atómico; las opciones de Eve; el atacante pasivo y el panel con su regla de honestidad |
| 5. Evaluación | Las pruebas y lo que cubren; el segundo ensayo en los tres computadores. Tabla: lo que Eve lee tras el robo, en tres columnas; la captura sin texto en claro |
| 6. Discusión y conclusiones | Metadatos; agotamiento de preclaves; lo que el protocolo no protege; D1 a D5; los dos casos de la versión 2 del contrato; conclusiones |
| Referencias | Especificaciones de Signal, RFC, Cohn-Gordon y otros, Aumasson y el repositorio |

Queda fuera: las demostraciones completas, los criterios de cada módulo, el código, los seis paneles uno por uno, el plan de respaldo y el detalle de cada archivo de pruebas.

## Las diapositivas

Con el estilo de los decks de los retos de Criptografía: Metropolis con Palatino y Euler, `aspectratio=167`, paleta `deepblue` y `accent`, bloques rellenos, viñetas $\diamond$, sin babel y sin láminas divisorias. Ninguna lámina baja de `\footnotesize`. El orden sigue los bloques de la sección 10.3 del maestro.

| Lámina | Título | Presenta | Tiempo |
|---|---|---|---|
| 1 | Portada | | 0:15 |
| 2 | El problema: Eve en medio | Santiago | 1:00 |
| 3 | X3DH paso a paso, con el esquema de Alice, Eve y Bob | Daniel | 1:30 |
| 4 | Qué impide cada pieza de X3DH | Daniel | 1:00 |
| 5 | Trinquete simétrico | Juan | 1:00 |
| 6 | Trinquete de Diffie-Hellman | Juan | 1:00 |
| 7 | Qué lee Eve después del robo | Juan | 1:00 |
| 8 | Tres computadores | Santiago | 0:45 |
| 9 | Implementación | Santiago | 1:15 |
| 10 | La demostración: el guion (sección 4.1 del maestro) | Santiago | 0:45 |
| 11 | Límites | Los tres | 0:30 |

**El esquema de X3DH** (lámina 3 y figura del informe): Alice a la izquierda, Bob a la derecha y Eve en el centro como el servidor que guarda paquetes y colas y lo graba todo. Bob publica su paquete en Eve (1); Alice lo pide aunque Bob esté desconectado (2); Eve lo entrega con una sola preclave de un solo uso y la borra (3); Alice calcula $DH_1$ a $DH_4$ y $SK$, y envía por Eve el mensaje inicial (4); Bob calcula lo mismo con los papeles cambiados. Un recuadro dice lo que Eve ve: todas las claves públicas y el texto cifrado, sin llegar a $SK$.

## Opcionales aprobados

- **O1.** La figura de las cadenas del trinquete también en el informe.
- **O2.** El guion del orador en `docs/presentacion/`: qué dice cada uno en cada lámina y en cuánto tiempo.
- **O3.** Los auxiliares de LaTeX en el `.gitignore`.
- **O4.** Este plan, en `planes/`.

## Cómo se comprueba y cómo se cierra

- Compilación con `pdflatex`: cero errores, cero cajas desbordadas o vacías, salvo el aviso de Fira de Metropolis.
- Cada página rasterizada y revisada; el informe en cinco páginas como máximo.
- Censo de convenciones y un script que coteja cada cifra con su fuente.
- Al cerrar: la sección 4.7 del maestro con `docs/presentacion/`, la 9.6 y la fila de Santiago 18 de los planes; se quita el `.gitkeep` de `docs/informe/`.

**Cerrado el 15 de diciembre de 2026.** Las dos compilaciones dan cero errores y cero cajas desbordadas o vacías; el informe tiene cinco páginas justas y las diapositivas once. El censo no encontró rayas, comillas, «sólo» ni «llave», ni el nombre del docente, y cada cifra coincide con su fuente: $638$ pruebas y $303$ de entregas en `pytest`, los parámetros en el código, los catorce textos en `demo/guion.json`, los motivos del atacante en `ensayo/attack_log.jsonl` y la escena del intermediario en `logs-mitm/server_log.jsonl`, con el paquete falso y el mensaje leído por Eve. Que los números de seguridad no coinciden en esa escena no queda en ningún registro, así que el informe lo atribuye a las pruebas.

**Compactado a tres páginas el 15 de diciembre de 2026**, a pedido de Santiago y con explicaciones más breves. Se conservan las seis secciones, las dos figuras, la tabla y las dos proposiciones, con una sola idea de prueba para ambas. Se quitaron la lista de módulos, la regla del panel, los dos casos de la versión 2 del contrato (y con ellos la cita de Sesame) y las direcciones de las dos especificaciones de Signal; el interlineado pasó de $1.02$ a $1$. Mismas comprobaciones: cero avisos, cada página rasterizada y el censo.
