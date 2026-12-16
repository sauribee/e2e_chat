# Plan maestro de implementación del chat cifrado de extremo a extremo tipo Signal

Plan para desarrollar la propuesta *Chat cifrado de extremo a extremo tipo Signal*, proyecto final de Criptografía y Seguridad Informática que une las variantes A (X3DH) y B (trinquete simétrico) del proyecto 17 del profesor y les añade el trinquete de Diffie-Hellman.

Escrito el 3 de diciembre de 2026, reorganizado el 5 de diciembre para el montaje con tres computadores y para repartir el trabajo entre los tres integrantes, con pasos numerados en lugar de un calendario, y adaptado el 6 de diciembre al repositorio `e2e_chat`. Sus fuentes:

- el enunciado del proyecto 17 del profesor, resumido en la sección 2.2;
- la propuesta en PDF (`Proyecto_Chat_E2E_Signal.pdf`, cuatro páginas);
- la especificación de X3DH (revisión 1, 4 de noviembre de 2016) y la del doble trinquete (*Double Ratchet*, revisión 4, 4 de noviembre de 2025), las dos en signal.org/docs;
- el código de los números de seguridad de libsignal (`rust/protocol/src/fingerprint.rs`).

Las remisiones a las notas del curso usan la numeración del PDF de `Notas\Criptografía y seguridad.tex` a esa fecha. Todo lo que este plan da por comprobado se ejecutó en este equipo con Python 3.12.10 y la biblioteca `cryptography` 50.0.2: los vectores de prueba de los RFC, la forma de la API, el algoritmo de los números de seguridad contra el vector de libsignal y la tabla de resultados esperados del atacante.

**Este es el plan maestro.** Fija el diseño, el contrato entre módulos (sección 5) y el orden de trabajo común (sección 9). Cada integrante tiene además un plan propio, en esta misma carpeta (`planes/` del repositorio), con sus archivos, sus funciones, sus pruebas y sus pasos en orden:

| Integrante | Personaje en la demostración | Le corresponde | Su plan |
|---|---|---|---|
| Daniel | Alice | Todo lo del saludo inicial: primitivas, llavero, X3DH, la sesión que une X3DH con el trinquete, los números de seguridad y las claves falsas de Eve | [Plan de implementación - Daniel](<Plan de implementación - Daniel.md>) |
| Juan | Bob, la víctima | El doble trinquete, el sobre de cada mensaje, el espejo con que Eve repite la recepción de Bob, la comparación y **todas las pruebas** | [Plan de implementación - Juan](<Plan de implementación - Juan.md>) |
| Santiago | Eve | Eve como servidor y como atacante, los clientes de consola, el panel web, la red, la instalación, la captura y la demostración | [Plan de implementación - Santiago](<Plan de implementación - Santiago.md>) |

**El computador de Eve es el de Santiago**, en el que se escribió este plan; la sección 4.5 da su estado comprobado. Si un plan personal y este no coinciden, manda el contrato de la sección 5, y la diferencia se corrige en los dos.

## Índice

1. [Resumen](#1-resumen)
2. [Alcance](#2-alcance)
3. [Decisiones técnicas](#3-decisiones-técnicas)
4. [Montaje con tres computadores y arquitectura](#4-montaje-con-tres-computadores-y-arquitectura)
5. [Contrato entre módulos](#5-contrato-entre-módulos)
6. [Diseño de cada componente](#6-diseño-de-cada-componente)
7. [Plan de pruebas](#7-plan-de-pruebas)
8. [Demostración en vivo](#8-demostración-en-vivo)
9. [Orden de trabajo](#9-orden-de-trabajo)
10. [Informe y presentación](#10-informe-y-presentación)
11. [Qué leer y dónde está en las notas](#11-qué-leer-y-dónde-está-en-las-notas)
12. [Riesgos y cómo se mitigan](#12-riesgos-y-cómo-se-mitigan)
13. [Lista de verificación de la entrega](#13-lista-de-verificación-de-la-entrega)
14. [Apéndice A: glosario](#apéndice-a-glosario)
15. [Apéndice B: fuentes](#apéndice-b-fuentes)

## 1. Resumen

Se construye un sistema de mensajería en Python con tres participantes, cada uno en su propio computador. **Alice** y **Bob** tienen un cliente de consola cada uno. **Eve** es el servidor de retransmisión (el «cartero» de la propuesta) y, a la vez, el adversario: guarda los paquetes de claves públicas y los mensajes pendientes, los entrega sin poder leer ninguno, graba todo lo que pasa por ella y, en la demostración, roba el estado de Bob. Lo que Eve ve y lo que consigue leer se proyecta en un panel web. Toda la lógica del protocolo la escribe el grupo; de la biblioteca `cryptography` solo se toman las primitivas: X25519, Ed25519, HKDF, HMAC y AES-GCM.

| Problema | Solución | Propiedad que se demuestra | Módulo |
|---|---|---|---|
| Acordar una clave secreta sin haberse visto, con Bob desconectado y con Eve en medio | X3DH: preclaves firmadas y tres o cuatro Diffie-Hellman | Autenticación mutua y acuerdo asíncrono | `keys.py`, `x3dh.py`, `session.py` |
| Eve podría entregar claves falsas y hacerse pasar por Bob | Números de seguridad comparados en persona | Detección del intermediario | `fingerprint.py`, `mitm.py` |
| Si roban el teléfono hoy, no deben poder leer lo de ayer | Trinquete simétrico: una clave nueva por mensaje, derivada con un paso de una sola vía | Secreto hacia adelante (*forward secrecy*) | `ratchet.py` |
| Si Eve roba el estado y se queda escuchando, debe perder el hilo | Trinquete de Diffie-Hellman: un par nuevo en cada cambio de turno | Seguridad poscompromiso (*post-compromise security*) | `ratchet.py` |
| Los mensajes pueden llegar desordenados o perderse | Número de mensaje en el encabezado y claves saltadas | La sesión no se desincroniza | `ratchet.py`, `session.py`, `client.py` |
| Eve no debe poder alterar los mensajes | Cifrado autenticado con el encabezado como dato asociado | Integridad | `envelope.py` |
| Bob puede estar desconectado | Eve guarda paquetes y colas | Asincronía | `server.py` |
| Hay que mostrar que todo lo anterior funciona | Atacante que roba el estado de Bob, comparación y panel web de Eve | Evidencia | `attacker.py`, `mirror.py`, `baselines.py`, `dashboard.py` |

Los cuatro hitos, en este orden y sin fecha (sección 9.2):

1. **Contrato congelado**: interfaces, formatos de bytes, protocolo de red y eventos del panel acordados y escritos en el repositorio.
2. **Criptografía en un proceso**: Alice y Bob conversan con X3DH, el doble trinquete y los números de seguridad reales, con mensajes desordenados y perdidos, sin red.
3. **Sistema completo en tres computadores**: Alice y Bob conversan a través de Eve, el atacante produce su tabla, la primera fase del panel funciona y hay captura en Wireshark. Se congela el núcleo.
4. **Entrega**: informe, diapositivas, segunda fase del panel y dos ensayos completos con tiempos.

## 2. Alcance

### 2.1 Entregables

Cada punto lleva el criterio con que se da por terminado.

| Entregable | Terminado cuando |
|---|---|
| X3DH | Alice y Bob derivan la misma $SK$ de $32$ bytes con y sin preclave de un solo uso; una firma falsa aborta el protocolo; Bob borra la preclave de un solo uso al aceptar el primer mensaje. |
| Doble trinquete completo, con mensajes desordenados o perdidos | Pasa las pruebas unitarias, las de entregas permutadas y con pérdidas, y las de secreto hacia adelante y seguridad poscompromiso de la sección 7. |
| Números de seguridad | Reproducen el vector de libsignal; Alice y Bob ven las mismas $60$ cifras cuando nadie está en medio, y cifras distintas en la escena del intermediario. |
| Eve, el servidor | Guarda paquetes, entrega una preclave de un solo uso por paquete y la borra, encola mensajes para usuarios desconectados, los entrega al reconectarse y registra todo en `server_log.jsonl`. |
| Clientes de Alice y Bob | Alice escribe a Bob desconectado; Bob se conecta, recibe y responde; la conversación sigue tras reiniciar los dos clientes. |
| Atacante | Reproduce la tabla de la sección 6.9 sobre el tráfico grabado por Eve, tanto sobre todo lo grabado como en modo de seguimiento. |
| Comparación | Da las tres columnas de la sección 6.9 (clave fija, trinquete solo simétrico y doble trinquete) sobre el mismo guion. |
| Panel web de Eve | Primera fase: paneles 1, 2, 5 y 6 de la sección 6.10, en vivo y en modo de repetición. Segunda fase: paneles 3 y 4. |
| Montaje en tres computadores | La demostración corre con Alice, Bob y Eve en portátiles distintos, sobre el hotspot de un celular. |
| Pruebas | `python -m pytest -q` pasa entero en los tres computadores: vectores conocidos, pruebas de cada módulo, entregas desordenadas, seguridad e integración por red (sección 7). |
| Captura, script de instalación y README | Hay una captura `.pcapng` de la demostración; `scripts/install.ps1` deja un computador limpio listo; el README explica cómo arrancar cada parte. |

### 2.2 Relación con el enunciado y con la propuesta

El enunciado del proyecto 17 del profesor, *Signal y el doble trinquete* (dos estrellas), parte de una idea: entender cómo consigue Signal que comprometer el estado actual no exponga los mensajes pasados. Propone dos variantes, y el proyecto cubre las dos enteras:

- **Variante A**: una versión simplificada de X3DH entre dos procesos propios, que establezca una clave compartida inicial a partir de varias claves públicas. Aquí es X3DH completo, con la sola simplificación de las dos claves de identidad (desviación D1), entre los clientes de Alice y Bob en dos computadores.
- **Variante B**: el trinquete simétrico a partir de una clave inicial, ilustrando o explicando de forma intuitiva el secreto hacia adelante, es decir, por qué comprometer el estado en un punto no permite descifrar los mensajes anteriores. Aquí es el doble trinquete completo. Lo ilustran la tabla del atacante, donde los mensajes que Bob ya había recibido antes del robo (A1 a A4, A6, B1 y B2) quedan ilegibles, y la columna del trinquete solo simétrico de la comparación (sección 6.9); lo explica el primer enunciado de la sección 10.2.

La propuesta pedía como mínimo X3DH, el doble trinquete completo, el servidor, dos clientes por consola y la demostración del atacante, y, entre los extras si había tiempo, los mensajes desordenados, la verificación de huellas (números de seguridad) y una interfaz web. Este plan lleva esos tres extras al entregable, con dos ajustes:

- **Los mensajes desordenados entran en el diseño desde el principio** (sección 6.4): no son un módulo aparte, sino cinco decisiones repartidas en las capas, baratas si se toman antes de escribir el código.
- **La interfaz web se hace del lado de Eve**, como panel de la demostración, porque es la pantalla que se proyecta (sección 6.10).

La comparación con la clave fija y con el trinquete solo simétrico sale de los problemas 2 y 3 tal como los plantea la propuesta; la segunda columna es, además, la variante B del proyecto 17 por sí sola.

## 3. Decisiones técnicas

| Aspecto | Decisión | Razón |
|---|---|---|
| Lenguaje | Python 3.12 | Lo pide la propuesta; es la versión de este equipo. |
| Primitivas | `cryptography` 50.x (`>=50,<51` en `requirements.txt`) | Trae X25519, Ed25519, HKDF, HMAC y AES-GCM. Comprobado con 50.0.2. |
| Curva | X25519 | La de Signal; RFC 7748. |
| Firma | Ed25519, con una clave aparte | Simplificación aceptada en la propuesta, en lugar de XEdDSA. |
| Hash | SHA-256 en HKDF y HMAC; SHA-512 en los números de seguridad | La especificación admite SHA-256 o SHA-512; los números siguen a libsignal. |
| KDF de X3DH | HKDF con sal de $32$ bytes nulos, material $F \parallel KM$ con $F$ igual a $32$ bytes `0xFF`, info `E2EChat_X3DH`, salida de $32$ bytes | Sección 2.2 de X3DH. |
| `KDF_RK` | HKDF con sal $RK$, material la salida de Diffie-Hellman, info `E2EChat_Ratchet`, salida de $64$ bytes | Sección 7.2 del doble trinquete. |
| `KDF_CK` | HMAC-SHA-256 con clave $CK$: `0x01` da la clave de mensaje, `0x02` la de cadena siguiente | Sección 7.2 del doble trinquete. |
| Cifrado de cada mensaje | AES-256-GCM, con clave y nonce derivados de la clave de mensaje por HKDF (info `E2EChat_MessageKeys`, $44$ bytes) | Lo fija la propuesta; ver la desviación D2. |
| `MAX_SKIP` | $1000$ por cadena y $2000$ por sesión | Sección 8.4 del doble trinquete; ver la sección 6.4. |
| Transporte | WebSocket con la biblioteca `websockets` 17.x y asyncio (`websockets.asyncio.server.serve` y `websockets.asyncio.client.connect`); mensajes JSON con los bytes en base64; puerto `8765` | Wireshark lo disecciona sin configuración. La 17.4 es la vigente en PyPI al 5 de diciembre de 2026. |
| Red | Hotspot de un celular; Eve escucha en `0.0.0.0:8765` | Las redes universitarias suelen aislar a los equipos entre sí o bloquear puertos poco comunes. |
| Panel de Eve | Biblioteca estándar de Python (`http.server`) con *Server-Sent Events*; HTML, CSS y JavaScript sin frameworks; puerto `8080`, solo en `127.0.0.1` | Ninguna dependencia nueva ni paso de compilación; la página solo dibuja. |
| Pruebas | `pytest` 9.x y `pytest-asyncio` 1.x | Vigentes en PyPI al 5 de diciembre de 2026 (9.2.0 y 1.5.0). No están instaladas en el computador de Eve: van en `requirements.txt` y las instala `install.ps1`. |
| Estilo | `ruff` 0.17.x para formato y estilo; anotaciones de tipo; comentarios y docstrings en inglés; identificadores en inglés | Uniforma el código de tres personas. |
| Repositorio | `e2e_chat`, público en GitHub (`https://github.com/sauribee/e2e_chat`), creado por Santiago, con el paquete de Python `e2echat` dentro; ramas con el nombre de quien las trabaja (`daniel/keys`, `juan/ratchet`, `santiago/server`) y revisión cruzada de cada *pull request* (sección 9.4) | Lo eligió Santiago; como es público, ningún estado, registro ni captura con claves entra en Git (sección 4.7). La revisión cruzada obliga a que cada uno lea el código de los otros, que es lo que pide una presentación de $60$ puntos. |
| Mensajes de commit | En español, `tipo: descripción` (`feat`, `fix`, `refactor`, `docs`, `test`) | Convención del grupo. |

### Desviaciones respecto de Signal

Cada una va en el informe con su razón.

- **D1. Dos claves de identidad.** Cada usuario tiene una clave X25519, $IK^{dh}$, que entra en los Diffie-Hellman, y una Ed25519, $IK^{sig}$, que firma. Para que Eve no pueda emparejar la clave de firma de Bob con una clave de Diffie-Hellman ajena, $IK^{sig}$ firma una vez $\mathrm{Encode}\left(IK^{dh}\right)$ (la *firma de vinculación*), y tanto los datos asociados como los números de seguridad usan las dos claves públicas juntas.
- **D2. AES-GCM en lugar de CBC con HMAC o SIV.** La sección 7.2 del doble trinquete recomienda esquemas que toleran el reuso accidental de una clave. Con AES-GCM, reusar una clave de mensaje con el mismo nonce entrega el o exclusivo de los textos planos y permite falsificar (Proposición 103 de las notas, §8.3). Con el doble trinquete cada clave se usa una sola vez, así que AES-GCM es correcto, **siempre que el estado nunca retroceda**. De ahí la regla R1 de los clientes (sección 6.8): el estado se guarda antes de enviar.
- **D3. Nonce derivado de la clave de mensaje.** Es una de las cuatro opciones que admite la sección 3.1 del doble trinquete: de la clave de mensaje $MK$ salen, con HKDF, $32$ bytes de clave y $12$ de nonce.
- **D4. Codificación de las claves públicas.** $\mathrm{Encode}(PK)$ es el byte `0x05` seguido de los $32$ bytes de $PK$, el byte de tipo que usa libsignal para Curve25519.
- **D5. Borrado.** En Python los `bytes` son inmutables y el recolector de basura decide cuándo libera la memoria, de modo que «borrar» una clave es soltar la referencia y sobrescribir el archivo de estado. Es la advertencia de la sección 8.1 del doble trinquete y de la Observación 260 de las notas: el secreto hacia adelante supone que las claves viejas de verdad desaparecen.

## 4. Montaje con tres computadores y arquitectura

### 4.1 Los tres computadores

| Computador | Personaje | Lo maneja | Qué corre | ¿Se proyecta? |
|---|---|---|---|---|
| 1 | Alice | Daniel, en su portátil | Su cliente de consola | No |
| 2 | Bob, la víctima | Juan, en su portátil | Su cliente de consola; su archivo de estado es el que Eve roba | No |
| 3 | Eve, el servidor | Santiago, en el computador en que se escribió este plan (sección 4.5) | Servidor, atacante, panel web y Wireshark | **Sí** |

En este plan, **Eve es el servidor**: el cartero de la propuesta, que además es el adversario. No es una concesión. En una red Wi-Fi con contraseña, un tercer computador no ve el tráfico entre otros dos sin un modo de captura especial; quien sí ve pasar todos los mensajes es quien los retransmite. Es, además, el modelo de amenaza de la propuesta: el servidor no es de fiar.

El público ve todo el tiempo la pantalla de Eve, es decir, **la vista del adversario**. Lo que Alice y Bob escriben se lee en voz alta y está en una diapositiva con el guion (sección 8.2).

### 4.2 Vista general

```
              Red local del hotspot de un celular (sin internet)

 +------------------------------+          +------------------------------+
 |  Computador 1: Alice         |          |  Computador 2: Bob           |
 |  cliente de consola          |          |  cliente de consola          |
 |  state/alice.json            |          |  state/bob.json              |
 +------------------------------+          +------------------------------+
                |                                         |       |
                | WebSocket, JSON         WebSocket, JSON |       | copia de
                v                                         v       | state/bob.json
 +------------------------------------------------------------+   | en una USB
 |  Computador 3: Eve (proyectado)                            |   | (el robo)
 |  servidor: paquetes, colas y registro server_log.jsonl     |<--+
 |  atacante: estado robado + registro -> attack_log.jsonl    |
 |  panel web en 127.0.0.1:8080: dibuja los dos registros     |
 |  Wireshark sobre el adaptador Wi-Fi                        |
 +------------------------------------------------------------+
```

### 4.3 Red y conexión

**La red.** Los tres portátiles se conectan al **hotspot de un celular**, que forma una red local propia.

- No hace falta internet: en la mayoría de teléfonos Android el hotspot funciona con los datos móviles apagados, y los portátiles se comunican entre sí aunque Windows avise «sin internet». En iPhone el hotspot suele exigir los datos activos.
- El tráfico entre los portátiles no gasta datos, porque no sale a internet. Para que Windows no los gaste con actualizaciones, la red se marca como «conexión de uso medido».
- Internet solo se necesita una vez, antes, para instalar las dependencias con `install.ps1`.

**La conexión**, paso a paso:

1. En el computador de Eve, el servidor escucha en todas las interfaces:
```powershell
python -m e2echat.server --host 0.0.0.0 --port 8765
```
2. En el mismo computador, se busca la dirección IPv4 del adaptador inalámbrico, que en el computador de Eve se llama `Wi-Fi` (algo como `192.168.x.y`; el teléfono la asigna al conectarse, así que se mira cada vez):
```powershell
Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4
```
3. El cortafuegos de Windows, solo en el computador de Eve y con una terminal de administrador. Windows marca como **pública** toda red nueva (así está hoy la red Wi-Fi de ese computador), y en una red pública no deja entrar conexiones. Primero se marca como privada la red del hotspot, con el computador ya conectado a ella, y después se abre el puerto `8765` solo en redes privadas:
```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```
```powershell
New-NetFirewallRule -DisplayName "e2echat" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
```
La regla queda creada hasta que se retire; después de la presentación se quita con `Remove-NetFirewallRule -DisplayName "e2echat"`.
4. En los computadores de Alice y Bob se comprueba que llegan a Eve. `ping` no sirve, porque Windows suele bloquearlo; se prueba el puerto:
```powershell
Test-NetConnection 192.168.x.y -Port 8765
```
5. Cada cliente se conecta:
```powershell
python -m e2echat.client alice --server ws://192.168.x.y:8765
```

El panel web corre también en el computador de Eve y escucha **solo en `127.0.0.1:8080`**: nadie más en el hotspot puede abrirlo.

### 4.4 Recursos y costo

- Tres portátiles con Python 3.12 (el de Santiago para Eve, los de Daniel y Juan para Alice y Bob), un celular con hotspot, una memoria USB (el robo) y el proyector con su cable o adaptador HDMI.
- Todo el software es gratuito: Python, `cryptography`, `websockets`, `pytest`, Wireshark (que instala Npcap, gratuito para uso personal) y un repositorio público en GitHub.
- No hay que contratar ningún servidor: Eve es uno de los portátiles.

### 4.5 El computador de Eve

Es el de Santiago. Su estado se comprobó el 5 de diciembre de 2026, y de ahí sale lo que hay que hacer antes de la primera prueba de red:

| Aspecto | Estado comprobado | Qué hay que hacer |
|---|---|---|
| Sistema | Windows 11 Home | Nada. |
| Python | 3.12.10, instalado para el usuario; no hay lanzador `py`, y hay además un Python 3.13 de Microsoft Store | Crear el entorno con `python`, que es el 3.12, y comprobar la versión dentro de `.venv`. |
| Bibliotecas | `cryptography` 50.0.2 instalada; `websockets`, `pytest` y `pytest-asyncio` no | Las instala `install.ps1` dentro del entorno. |
| Herramientas | Git 2.53, GitHub CLI (`gh`) y VS Code | Nada. |
| Wireshark y Npcap | Wireshark 5.0.0 y Npcap 1.89, instalados en el paso Santiago 1; capturan sin terminal de administrador, también en *loopback* | Nada. |
| Red | Adaptador inalámbrico `Wi-Fi` (Realtek 8822CE); el Ethernet, desconectado; la red actual, marcada como pública | Marcar como privada la red del hotspot (sección 4.3). |
| Cortafuegos | Activo en los tres perfiles | La regla del puerto `8765` (sección 4.3). |
| Puertos `8765` y `8080` | Libres | Nada. |
| Permisos | La sesión normal no es de administrador | Una terminal de administrador para las dos órdenes de la sección 4.3. |
| PowerShell | Política `RemoteSigned` para el usuario | `install.ps1` corre sin cambiarla. |
| Disco | Espacio de sobra en `C:` y en `D:` | El repositorio está en `C:\Users\surib\Proyectos\e2e_chat`. |

El repositorio está en `C:\Users\surib\Proyectos\e2e_chat`, una ruta sin espacios ni tildes, y los cuatro planes viven en su carpeta `planes/`. En ese computador viven además, fuera de Git, los registros (`logs/`), el estado robado (`robado/`) y los registros del mejor ensayo (`ensayo/`).

### 4.6 Capas

1. **Núcleo criptográfico** (`primitives`, `keys`, `x3dh`, `ratchet`, `envelope`, `session`, `fingerprint`): funciones y clases puras, sin red, sin disco y sin `print`. Todo se prueba en un solo proceso, como aconseja la propuesta, para no confundir errores criptográficos con errores de comunicación.
2. **Aplicación** (`client`): orquesta el núcleo, guarda el estado en disco y habla con Eve.
3. **Eve** (`server`, `protocol`, `attacker`, `mirror`, `mitm`, `baselines`, `dashboard`): mueve bytes que no entiende, los registra y, como adversario, intenta leerlos.

Regla: ningún módulo del núcleo importa nada de las otras dos capas. El atacante sí usa el núcleo, porque repite la lógica de recepción de la víctima.

### 4.7 Estructura del repositorio

Cada archivo lleva el nombre de quien lo escribe.

```
e2e_chat/                     # C:\Users\surib\Proyectos\e2e_chat on Eve's computer
  README.md                   # how to install, connect and run each part (Santiago)
  requirements.txt            # pinned dependencies (Santiago)
  pyproject.toml              # ruff and pytest settings (Santiago)
  .gitignore                  # .venv, state, logs and captures stay out (Santiago)
  planes/                     # the four implementation plans, this one included
  e2echat/
    __init__.py
    errors.py                 # shared exceptions (contract session, committed by Daniel)
    primitives.py             # wrappers over cryptography (Daniel)
    encoding.py               # base64 and fixed-width integers (Daniel)
    keys.py                   # identity keys, prekeys, bundles (Daniel)
    x3dh.py                   # x3dh_initiate, x3dh_respond (Daniel)
    session.py                # X3DH + Double Ratchet glue, one per contact (Daniel)
    fingerprint.py            # safety numbers (Daniel)
    mitm.py                   # Eve's forged identity for the swap-bundle scene (Daniel)
    envelope.py               # header, AD concatenation, AEAD wrapper (Juan)
    ratchet.py                # Double Ratchet state machine, skipped keys included (Juan)
    mirror.py                 # replays the victim's receive logic on a stolen state (Juan)
    baselines.py              # static-key and symmetric-only sessions, comparison (Juan)
    protocol.py               # network messages and log events (Santiago)
    fake_session.py           # stand-in session for testing the network early (Santiago)
    server.py                 # Eve: relay server and its log (Santiago)
    client.py                 # console client for Alice and Bob (Santiago)
    attacker.py               # Eve as attacker: stolen state + log (Santiago)
    dashboard.py              # Eve's web panel: serves the page and streams the logs (Santiago)
  dashboard/                  # Santiago
    index.html                # panel layout
    panel.css
    panel.js                  # draws events, no cryptography
  demo/
    guion.json                # demo script, shown as reference only (contract session)
  tests/                      # Juan
    conftest.py               # shared fixtures
    test_primitives.py        # RFC test vectors
    test_encoding.py
    test_keys.py
    test_x3dh.py
    test_fingerprint.py       # libsignal test vector
    test_envelope.py
    test_ratchet.py
    test_ratchet_delivery.py  # permuted, lost and duplicated deliveries
    test_session.py
    test_mitm.py
    test_mirror.py
    test_baselines.py
    test_security.py          # forward secrecy, post-compromise security, tampering, replay, intermediary
    test_server.py
    test_client.py
    test_integration.py       # two clients over a real server on localhost
    test_attacker.py
    test_dashboard.py         # event stream order and replay mode
  scripts/
    install.ps1               # venv + requirements on Windows (Santiago)
    echo_check.py             # checks the websockets asyncio API (Santiago)
  docs/
    informe/                  # the report, source and PDF
    presentacion/             # the slides, source and PDF, and the speaker script
    capturas/                 # Wireshark captures and screenshots
```

Quedan fuera de Git, en `.gitignore`: `.venv/`, `state/` y `state-*/` (el estado de cada cliente), `logs/` y `logs-*/` (los registros de Eve), `robado/`, `ensayo/`, las capturas `.pcapng` salvo las de `docs/capturas/`, los auxiliares de LaTeX de `docs/` y las cachés de Python, `pytest` y `ruff`. Como el repositorio es público, esta regla es de seguridad: un `state/` subido publicaría las claves privadas de Alice y de Bob, y un `logs/`, el tráfico grabado de un ensayo.

## 5. Contrato entre módulos

Es el primer entregable (hito 1). Se pensó para escribirlo entre los tres en una sola sesión, el paso Común 1, con los cuerpos de las funciones vacíos (`raise NotImplementedError`) y sus docstrings, antes que el código. El código llegó antes, escrito contra este mismo texto, y en Común 1 Santiago, con el visto bueno de Daniel y de Juan, repasó el contrato contra lo que había en `main` y confirmó los puntos que el código había añadido: esa fue la versión 1. La versión 2, también con el visto bueno de Daniel y de Juan, cambia la regla del cliente al recibir (sección 5.6) y el formato del estado (sección 5.15): el cliente guarda sus sesiones anteriores con cada contacto y los `msg_id` que envía, y así resuelve el inicio simultáneo y fecha bien el robo (preguntas 13 y 14 de la sección 10.4). Otro cambio pide acuerdo de los tres y otra versión.

### 5.1 Primitivas (`primitives.py`)

Es el único módulo que importa `cryptography`. Las firmas siguientes se probaron con la versión 50.0.2.

```python
# e2echat/primitives.py
# Thin wrappers over the cryptography library. Every other module calls these
# functions and never the library directly, so byte formats live in one place.

KEY_LEN = 32          # X25519 keys, root keys, chain keys, message keys
CURVE_TYPE = b"\x05"  # first byte of Encode(PK), as in libsignal

def generate_dh() -> X25519PrivateKey: ...
def public_bytes(private_key: X25519PrivateKey | Ed25519PrivateKey) -> bytes: ...  # 32 bytes
def dh(private_key: X25519PrivateKey, public_key: bytes) -> bytes: ...            # 32 bytes
def encode_pk(public_key: bytes) -> bytes: ...   # CURVE_TYPE || public_key, 33 bytes
def decode_pk(data: bytes) -> bytes: ...         # checks prefix and length, raises EncodingError

def generate_signing_key() -> Ed25519PrivateKey: ...
def sign(private_key: Ed25519PrivateKey, message: bytes) -> bytes: ...  # 64 bytes
def verify(public_key: bytes, signature: bytes, message: bytes) -> None: ...  # raises SignatureError

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes: ...
def hmac_sha256(key: bytes, data: bytes) -> bytes: ...

def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, ad: bytes) -> bytes: ...
def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, ad: bytes) -> bytes: ...  # raises DecryptionError

def private_bytes(private_key: X25519PrivateKey | Ed25519PrivateKey) -> bytes: ...  # 32 bytes, for to_dict
def load_dh_private(data: bytes) -> X25519PrivateKey: ...
def load_signing_private(data: bytes) -> Ed25519PrivateKey: ...
def sha512(data: bytes) -> bytes: ...  # 64 bytes, for the safety numbers
```

Con la biblioteca: `X25519PrivateKey.generate()`, `exchange(X25519PublicKey.from_public_bytes(...))`, `public_key().public_bytes_raw()`, `Ed25519PrivateKey.sign`, `Ed25519PublicKey.verify` (lanza `InvalidSignature`), `HKDF(algorithm=hashes.SHA256(), length=..., salt=..., info=...).derive(ikm)`, `hmac.HMAC(key, hashes.SHA256())` y `AESGCM(key).encrypt(nonce, data, associated_data)` (lanza `InvalidTag`). Las excepciones de la biblioteca se traducen a las de `errors.py`, para que ningún otro módulo dependa de ella. `dh` lanza además `EncodingError` si la clave pública no tiene $32$ bytes o si el resultado es nulo, que es lo que da una clave de orden pequeño: en ese caso la biblioteca lanza `ValueError` (comprobado).

`encoding.py` (Daniel) tiene las ayudas de formato que usan los demás: `b64e(data) -> str` y `b64d(text) -> bytes`, base64 estándar con relleno (`b64d` lanza `EncodingError`), y `u16(n) -> bytes`, `u32(n) -> bytes` y `read_u32(data, offset=0) -> int`, enteros sin signo *big endian* de $2$ y $4$ bytes.

### 5.2 Formatos de bytes

| Objeto | Formato | Tamaño |
|---|---|---|
| $\mathrm{Encode}(PK)$ | `0x05` y la clave pública X25519 en crudo | $33$ bytes |
| Identidad pública | $\mathrm{Encode}\left(IK^{dh}\right)$ seguido de $IK^{sig}$ en crudo | $65$ bytes |
| Firma de vinculación | $\mathrm{Sig}\left(IK^{sig}, \mathrm{Encode}\left(IK^{dh}\right)\right)$ | $64$ bytes |
| Firma de la preclave | $\mathrm{Sig}\left(IK^{sig}, \mathrm{Encode}(SPK)\right)$ | $64$ bytes |
| Datos asociados de X3DH, $AD$ | identidad pública de Alice seguida de la de Bob | $130$ bytes |
| Encabezado del doble trinquete | `dh` ($32$ bytes) seguido de `pn` y `n`, cada uno en $4$ bytes *big endian* | $40$ bytes |
| `CONCAT(ad, header)` | longitud de `ad` en $2$ bytes *big endian*, `ad` y el encabezado | $2 + \lvert ad \rvert + 40$ bytes |
| Texto cifrado | salida de AES-GCM: cifrado y etiqueta de $16$ bytes | $\lvert m \rvert + 16$ bytes |

El prefijo de longitud de `CONCAT` es el que pide la sección 3.1 del doble trinquete cuando `ad` no es analizable por sí solo; con él, a cada cadena le corresponde un único par.

### 5.3 Llavero (`keys.py`)

```python
@dataclass(frozen=True)
class IdentityPublicKey:
    dh: bytes                 # IK_dh, X25519, 32 bytes
    sig: bytes                # IK_sig, Ed25519, 32 bytes
    binding_signature: bytes  # Sig(IK_sig, Encode(IK_dh)), 64 bytes

    def to_bytes(self) -> bytes: ...      # Encode(dh) || sig, 65 bytes
    def verify_binding(self) -> None: ... # raises SignatureError
    def to_dict(self) -> dict: ...        # {"dh", "sig", "binding_signature"} in base64
    @classmethod
    def from_dict(cls, data: dict) -> "IdentityPublicKey": ...

@dataclass(frozen=True)
class IdentityKeyPair:
    dh_private: X25519PrivateKey
    sig_private: Ed25519PrivateKey
    binding_signature: bytes

    @classmethod
    def generate(cls) -> "IdentityKeyPair": ...
    def public(self) -> IdentityPublicKey: ...
    def to_dict(self) -> dict: ...        # private halves included: only for the state file
    @classmethod
    def from_dict(cls, data: dict) -> "IdentityKeyPair": ...

@dataclass(frozen=True)
class PreKeyBundle:
    user_id: str
    identity: IdentityPublicKey
    signed_prekey_id: int
    signed_prekey: bytes             # SPK, X25519, 32 bytes
    signed_prekey_signature: bytes   # Sig(IK_sig, Encode(SPK)), 64 bytes
    one_time_prekey_id: int | None = None
    one_time_prekey: bytes | None = None  # OPK, X25519, 32 bytes; None when Eve has none left

    def verify(self) -> None: ...    # binding and SPK signature, raises SignatureError
    def to_dict(self) -> dict: ...   # the "bundle" JSON of section 5.8
    @classmethod
    def from_dict(cls, data: dict) -> "PreKeyBundle": ...

class PreKeyStore:
    """Private halves of the owner's prekeys. Lives only on the owner's device."""
    def __init__(self) -> None: ...  # empty store, counters at 1
    def new_signed_prekey(self, identity: IdentityKeyPair) -> tuple[int, bytes, bytes]: ...  # (id, public, signature)
    def current_signed_prekey_id(self) -> int: ...
    def public_signed_prekey(self) -> tuple[int, bytes, bytes]: ...   # current (id, public, signature)
    def new_one_time_prekeys(self, count: int) -> list[tuple[int, bytes]]: ...  # (id, public), ids never reused
    def public_one_time_prekeys(self) -> list[tuple[int, bytes]]: ...  # every unconsumed (id, public)
    def signed_prekey(self, prekey_id: int) -> X25519PrivateKey: ...      # raises UnknownPreKeyError
    def one_time_prekey(self, prekey_id: int) -> X25519PrivateKey: ...    # does not delete
    def consume_one_time_prekey(self, prekey_id: int) -> None: ...         # deletes for good
    def one_time_prekey_count(self) -> int: ...
    def to_dict(self) -> dict: ...
    @classmethod
    def from_dict(cls, data: dict) -> "PreKeyStore": ...
```

`PreKeyStore()` se crea sin argumentos, vacío; así lo crea el cliente desde el paso Santiago 8. `IdentityKeyPair` es inmutable, como `IdentityPublicKey` y `PreKeyBundle`, y los dos campos de la preclave de un solo uso del paquete valen `None` si no se dan. Las tres cosas se confirmaron en la sesión de contrato (Común 1).

### 5.4 Saludo inicial (`x3dh.py`)

```python
X3DH_INFO = b"E2EChat_X3DH"
X3DH_SALT = bytes(32)          # 32 zero bytes
X3DH_F = b"\xff" * 32          # domain separator of section 2.2 of the X3DH specification

@dataclass(frozen=True)
class InitialHeader:
    """X3DH part of Alice's first messages: what Bob needs to derive SK."""
    identity: IdentityPublicKey   # IK_A
    ephemeral_key: bytes          # EK_A, 32 bytes
    signed_prekey_id: int
    one_time_prekey_id: int | None = None

    def to_dict(self) -> dict: ...   # the "initial" JSON of section 5.8
    @classmethod
    def from_dict(cls, data: dict) -> "InitialHeader": ...

def kdf_x3dh(dh_outputs: list[bytes]) -> bytes: ...   # HKDF of F || DH1 || DH2 || ..., 32 bytes
def associated_data(initiator: IdentityPublicKey,
                    responder: IdentityPublicKey) -> bytes: ...  # 130 bytes, initiator first

def x3dh_initiate(identity: IdentityKeyPair,
                  bundle: PreKeyBundle) -> tuple[bytes, bytes, InitialHeader]:
    """Alice's side. Returns (sk, ad, initial_header).

    Raises SignatureError if the binding or the prekey signature fails.
    The ephemeral private key and the DH outputs are dropped before returning.
    """

def x3dh_respond(identity: IdentityKeyPair, store: PreKeyStore,
                 header: InitialHeader) -> tuple[bytes, bytes]:
    """Bob's side. Returns (sk, ad).

    Checks Alice's binding signature. Does not delete the one-time prekey:
    Session.accept does it only after the first message decrypts, as section 3.4
    of the X3DH specification requires.
    """
```

La propuesta escribía `x3dh_initiate(bundle) → (SK, mensaje_inicial)`; el contrato añade la identidad propia, que hace falta para $DH_1$, y devuelve aparte los datos asociados, que el doble trinquete necesita en cada mensaje.

### 5.5 Doble trinquete (`ratchet.py` y `envelope.py`)

```python
# envelope.py
HEADER_LEN = 40

@dataclass(frozen=True)
class Header:
    dh: bytes   # sender's current ratchet public key, 32 bytes
    pn: int     # number of messages in the sender's previous sending chain
    n: int      # message number in the current sending chain

    def to_bytes(self) -> bytes: ...  # dh || pn (4 bytes) || n (4 bytes), big endian
    @staticmethod
    def from_bytes(data: bytes) -> "Header": ...  # raises EncodingError if not 40 bytes

def concat(ad: bytes, header: Header) -> bytes: ...        # len(ad) in 2 bytes || ad || header
def message_keys(mk: bytes) -> tuple[bytes, bytes]: ...    # (AES key, 32 bytes; nonce, 12 bytes)
def seal(mk: bytes, plaintext: bytes, associated: bytes) -> bytes: ...
def open_sealed(mk: bytes, ciphertext: bytes, associated: bytes) -> bytes: ...  # raises DecryptionError

# ratchet.py
MAX_SKIP = 1000            # per chain
MAX_SKIPPED_TOTAL = 2000   # per session
MAX_CHAIN_AGE = 5          # DH steps after which a chain's skipped keys are deleted

def kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]: ...  # (new root key, chain key)
def kdf_ck(ck: bytes) -> tuple[bytes, bytes]: ...                 # (next chain key, message key)

class DoubleRatchet:
    @classmethod
    def init_alice(cls, sk: bytes, bob_ratchet_public: bytes) -> "DoubleRatchet": ...
    @classmethod
    def init_bob(cls, sk: bytes, bob_ratchet_pair: X25519PrivateKey) -> "DoubleRatchet": ...

    def encrypt(self, plaintext: bytes, ad: bytes) -> tuple[Header, bytes]: ...  # ProtocolError if no sending chain yet
    def decrypt(self, header: Header, ciphertext: bytes, ad: bytes) -> bytes: ...
    def decrypt_explained(self, header: Header, ciphertext: bytes,
                          ad: bytes) -> tuple[bytes, str]: ...  # path: "skipped", "current_chain" or "new_chain"
    # decrypt and decrypt_explained are transactional: on any exception the state is left untouched

    def summary(self) -> dict: ...   # counters and key prefixes for the client's /state
    def to_dict(self) -> dict: ...
    @classmethod
    def from_dict(cls, data: dict) -> "DoubleRatchet": ...
```

`init_alice` e `init_bob` conservan los nombres de la especificación: Alice es la que inicia la conversación y Bob el que publicó sus preclaves y responde.

### 5.6 Sesión (`session.py`)

Es la pieza que une X3DH con el doble trinquete según la sección 7.1 de la especificación del doble trinquete. Es lo único que ve el cliente.

```python
@dataclass(frozen=True)
class WireMessage:
    initial: InitialHeader | None   # present until Alice receives Bob's first reply
    header: Header
    ciphertext: bytes

    def to_dict(self) -> dict: ...  # the "message" JSON of section 5.8
    @classmethod
    def from_dict(cls, data: dict) -> "WireMessage": ...

class Session:
    """One conversation with one contact."""
    ratchet: DoubleRatchet   # read by the attacker's mirror and by /state
    ad: bytes                # 130 bytes, Alice's identity first

    @classmethod
    def start(cls, me: IdentityKeyPair, bundle: PreKeyBundle) -> "Session": ...
    @classmethod
    def accept(cls, me: IdentityKeyPair, store: PreKeyStore,
               message: WireMessage) -> tuple["Session", bytes]: ...  # also returns the first plaintext

    def encrypt(self, plaintext: bytes) -> WireMessage: ...
    def decrypt(self, message: WireMessage) -> bytes: ...
    def matches_initial(self, initial: InitialHeader) -> bool: ...  # created by this same EK_A?
    def peer_identity(self) -> IdentityPublicKey: ...
    def to_dict(self) -> dict: ...
    @classmethod
    def from_dict(cls, data: dict) -> "Session": ...
```

Regla del cliente al recibir, con varias sesiones por contacto como en Signal. El cliente guarda con cada contacto una sesión activa, con la que envía, y hasta $5$ sesiones archivadas, de la más reciente a la más vieja (sección 5.15):

- un mensaje con `initial` se descifra con la sesión, activa o archivada, que ese `initial` creó (`matches_initial`), y `decrypt` ignora el `initial` repetido; si ninguna lo creó, se crea una sesión con `Session.accept`;
- un mensaje sin `initial` se prueba con la activa y después con las archivadas;
- la sesión que descifra queda como activa, y la que era activa pasa al archivo. Si ninguna descifra, el mensaje se descarta con un aviso y, como el descifrado es transaccional, ninguna sesión cambia.

Así, si Alice y Bob se escriben por primera vez a la vez, cada uno acepta la sesión del otro sin perder la suya: todos los mensajes se descifran, y el primer intercambio que no se cruza los deja en la misma sesión (pregunta 13 de la sección 10.4).

### 5.7 Números de seguridad (`fingerprint.py`)

```python
ITERATIONS = 5200   # as in libsignal
VERSION = b"\x00\x00"

def fingerprint(stable_id: bytes, identity: bytes, iterations: int = ITERATIONS) -> str: ...
    # 30 digits for one party; identity is the 65-byte public identity

def safety_number(local_id: str, local_identity: bytes,
                  remote_id: str, remote_identity: bytes,
                  iterations: int = ITERATIONS) -> str: ...
    # 60 digits, the smaller half first, so both parties see the same number

def format_safety_number(number: str) -> str: ...   # 12 groups of 5 digits
```

### 5.8 Protocolo de red (`protocol.py`)

Mensajes JSON por WebSocket; todo campo binario va en base64. `protocol.py` (Santiago) los lee y escribe con `encode_message` y `decode_message`, que lanza `ProtocolError` ante un tipo o un campo que no está en esta tabla, y escribe los registros de la sección 5.9 con `EventLog`; el detalle está en su plan.

| `type` | Sentido | Campos | Efecto |
|---|---|---|---|
| `hello` | cliente a Eve | `user` | Asocia la conexión a un usuario; Eve responde con los `deliver` pendientes. |
| `register` | cliente a Eve | `user`, `identity`, `signed_prekey`, `one_time_prekeys` | Publica el paquete. |
| `upload_prekeys` | cliente a Eve | `one_time_prekeys` | Repone preclaves de un solo uso. |
| `fetch_bundle` | cliente a Eve | `user` | Pide el paquete de otro usuario. |
| `bundle` | Eve a cliente | el paquete, con una preclave de un solo uso como máximo | Eve borra la preclave entregada. |
| `fetch_identity` | cliente a Eve | `user` | Pide solo la identidad pública de otro usuario, para los números de seguridad. |
| `identity` | Eve a cliente | `user`, `identity` | Respuesta a `fetch_identity`; no consume preclaves. |
| `send` | cliente a Eve | `to`, `message` | Eve encola el mensaje y le asigna `msg_id`. |
| `deliver` | Eve a cliente | `msg_id`, `from`, `timestamp`, `message` | Entrega un mensaje. |
| `ack` | cliente a Eve | `msg_id` | Eve lo borra de la cola. |
| `prekeys_low` | Eve a cliente | `remaining` | Aviso cuando quedan menos de $5$ preclaves de un solo uso. |
| `ok` | Eve a cliente | `request` y, según el caso, `registered`, `pending` o `msg_id` | Confirma `hello`, `register`, `upload_prekeys` y `send`. |
| `error` | Eve a cliente | `reason` | Error de protocolo. |

Ejemplo de un `send` de Alice antes de recibir la primera respuesta de Bob:

```json
{
  "type": "send",
  "to": "bob",
  "message": {
    "initial": {
      "identity_dh": "BQjX...", "identity_sig": "q3Zf...", "binding_signature": "fT0a...",
      "ephemeral_key": "m9Ak...", "signed_prekey_id": 1, "one_time_prekey_id": 17
    },
    "header": "Hk2p...",
    "ciphertext": "c1Rw..."
  }
}
```

Las formas de los objetos que viajan, todas con los bytes en base64:

| Objeto | Forma | La produce y la lee |
|---|---|---|
| Identidad pública | `{"dh", "sig", "binding_signature"}` | `IdentityPublicKey.to_dict` y `from_dict` |
| Preclave firmada, en `register` | `{"id", "public", "signature"}` | El cliente, con `PreKeyStore.public_signed_prekey` |
| Preclaves de un solo uso, en `register` y `upload_prekeys` | lista de `{"id", "public"}` | El cliente, con `PreKeyStore.public_one_time_prekeys` |
| Paquete, en `bundle` | `{"user", "identity", "signed_prekey", "one_time_prekey"}`, con `one_time_prekey` igual a `{"id", "public"}` o `null` | Eve lo arma con lo registrado; el cliente lo lee con `PreKeyBundle.from_dict` |
| Mensaje, en `send` y `deliver` | `{"initial", "header", "ciphertext"}`, con `initial` como en el ejemplo o `null` | `WireMessage.to_dict` y `from_dict` |

### 5.9 Eventos de los registros (`protocol.py`)

Los dos registros son archivos JSONL, un evento por línea, cada uno con su campo `time`. Son el contrato entre quien los escribe (el servidor y el atacante, de Santiago, con lo que responde el espejo de Juan) y quien los dibuja (el panel, de Santiago); Juan los usa además en sus pruebas. Van en `logs/` del computador de Eve.

**`server_log.jsonl`**, lo escribe Eve como servidor:

| `event` | Campos | Cuándo |
|---|---|---|
| `registered` | `user`, `identity`, `signed_prekey`, `one_time_prekeys` (cuántas) | Un usuario publica su paquete; las públicas alimentan el panel 4. |
| `connected`, `disconnected` | `user` | Cambia la conexión de un usuario. |
| `bundle_served` | `user`, `requested_by`, `one_time_prekey_id`, `one_time_prekeys_left`, `forged` | Eve entrega un paquete; `forged` es verdadero en la escena del intermediario. |
| `stored` | `msg_id`, `from`, `to`, `size`, `initial`, `header`, `ciphertext` | Llega un mensaje. Se registra siempre, también si después se pierde. |
| `delivered` | `msg_id` | El destinatario confirmó con `ack`. |
| `dropped` | `msg_id` | Eve lo pierde a propósito (`--drop`). |
| `mitm_read` | `msg_id`, `plaintext` | Escena del intermediario: Eve descifra con sus claves falsas. |

**`attack_log.jsonl`**, lo escribe Eve como atacante:

| `event` | Campos | Cuándo |
|---|---|---|
| `state_loaded` | `victim` | Eve carga el estado robado. |
| `attempt` | `msg_id`, `readable`, `plaintext` (si lo leyó), `reason` | Eve intenta descifrar un mensaje grabado. |
| `baseline` | `mode` (`static` o `symmetric`), `label`, `readable` | Una celda de la comparación. |

Valores de `reason`, que el panel muestra como explicación de cada resultado: `skipped_key` (clave saltada que Bob tenía guardada), `sending_chain` (cadena de envío robada), `receiving_chain` (cadena de recepción robada), `stolen_ratchet_key` (Diffie-Hellman con la clave de trinquete robada), `deleted_key` (ilegible: su clave se borró antes del robo) y `new_ratchet_key` (ilegible: par generado después del robo).

### 5.10 Excepciones (`errors.py`)

`EncodingError`, `SignatureError`, `UnknownPreKeyError`, `DecryptionError`, `TooManySkippedError` y `ProtocolError`, todas hijas de `E2EChatError`. La regla: el núcleo lanza, el cliente decide (descarta el mensaje, avisa al usuario o aborta la sesión).

### 5.11 Sesión falsa (`fake_session.py`, Santiago)

Implementa la interfaz de `Session` sin criptografía: el texto cifrado es el texto plano con el prefijo `FAKE:`, y el encabezado mide $40$ bytes como el real, con una clave de trinquete falsa que cambia en cada cambio de turno y los contadores del algoritmo real, claves saltadas incluidas. Con ella Santiago prueba a Eve y los clientes desde el principio, sin esperar la sesión de Daniel, como prevé la propuesta, y cuando esta llega (paso Santiago 13) la sustituye por la real cambiando una sola importación. El detalle está en la sección 7 de su plan.

### 5.12 Intermediario (`mitm.py`, Daniel)

Las claves falsas con que Eve se hace pasar por Bob en la escena de la sección 6.6. Usa solo `keys`, `x3dh` y `session`.

```python
class FakeIdentity:
    """Eve's forged identity and prekeys, used to impersonate one user."""
    def __init__(self, impersonated_user: str, one_time_prekeys: int = 20) -> None: ...
    def public_identity(self) -> IdentityPublicKey: ...
    def bundle(self) -> PreKeyBundle: ...   # forged bundle under the victim's name, one OPK per call
    def read(self, sender: str, message: WireMessage) -> bytes: ...  # what the sender wrote to the victim
```

### 5.13 Espejo del atacante (`mirror.py`, Juan)

Repite la recepción de la víctima sobre una copia de su estado robado, en las dos direcciones, sin inyectar nada.

```python
REASONS = ("skipped_key", "sending_chain", "receiving_chain",
           "stolen_ratchet_key", "deleted_key", "new_ratchet_key")

@dataclass(frozen=True)
class Attempt:
    readable: bool
    plaintext: bytes | None
    reason: str                      # one of REASONS

class PassiveMirror:
    def __init__(self, stolen: DoubleRatchet, ad: bytes) -> None: ...
    def attempt(self, header: Header, ciphertext: bytes, *,
                sent_by_victim: bool, after_theft: bool) -> Attempt: ...
```

### 5.14 Comparación (`baselines.py`, Juan)

```python
class StaticKeySession: ...          # one key derived from SK for every message
class SymmetricRatchetSession: ...   # the two symmetric chains, no Diffie-Hellman ratchet

@dataclass(frozen=True)
class ComparisonRow:
    label: str            # "A1", "B3", ...
    after_theft: bool
    static: bool          # readable by Eve with a static key
    symmetric: bool       # readable with the symmetric ratchet alone
    double: bool          # readable with the Double Ratchet

def load_script(path: Path) -> dict: ...                      # demo/guion.json
def run_comparison(script: dict) -> list[ComparisonRow]: ...  # whole script in one process, theft included
```

### 5.15 Archivo de estado de los clientes

`state/<usuario>.json`, escrito por el cliente (Santiago) con piezas de Daniel y de Juan:

```json
{
  "version": 2,
  "user": "bob",
  "identity": "<IdentityKeyPair.to_dict()>",
  "prekeys": "<PreKeyStore.to_dict()>",
  "sessions": {"alice": "<Session.to_dict(), with DoubleRatchet.to_dict() inside>"},
  "archived_sessions": {},
  "seen_msg_ids": [1, 2, 3, 6, 8],
  "sent_msg_ids": [4, 5],
  "known_identities": {"alice": "<IdentityPublicKey.to_dict()>"}
}
```

El ejemplo es el estado de Bob robado después de A6. `sessions` tiene la sesión activa con cada contacto y `archived_sessions` las anteriores, como listas de `Session.to_dict()` por contacto, de la más reciente a la más vieja y con $5$ como máximo (regla de la sección 5.6). En la demostración nunca hay sesiones archivadas.

`seen_msg_ids` son los mensajes que el cliente ya procesó (regla R3) y `sent_msg_ids` los que envió, con el `msg_id` que trae el `ok` de Eve (sección 5.8); al recibir ese `ok`, el cliente guarda otra vez. El atacante usa las dos listas para saber cuándo fue el robo: un mensaje es anterior al robo si su `msg_id` no pasa de $\max(\texttt{seen\_msg\_ids} \cup \texttt{sent\_msg\_ids})$. Sin los enviados, un mensaje que la víctima envió después de su último recibido y antes del robo quedaría del lado de después (pregunta 14 de la sección 10.4). Si Eve se reinicia, la nueva numera desde $1$: el cliente que se registra de nuevo vacía las dos listas (si no, R3 descartaría los mensajes nuevos), así que el momento del robo se lee siempre contra el registro de la Eve en curso. El vaciado se añadió en el paso Santiago 9 y se confirmó en la sesión de contrato (Común 1); `archived_sessions` y `sent_msg_ids` son de la versión 2, y el cliente y el atacante rechazan un estado de la versión 1.

### 5.16 Guion de la demostración (`demo/guion.json`)

Lo usan la prueba de seguridad, la comparación y el panel, que lo muestra rotulado como «guion, no lo conoce Eve». Con estos textos, y sin más tráfico, Eve numera los mensajes del $1$ al $14$ en este orden, y A5 es el séptimo.

```json
{
  "victim": "bob",
  "peer": "alice",
  "drop": ["A5"],
  "steal_after": "A6",
  "messages": [
    {"label": "A1", "from": "alice", "text": "Hola Bob, te escribo aunque estés desconectado."},
    {"label": "A2", "from": "alice", "text": "Cuando te conectes, avísame."},
    {"label": "A3", "from": "alice", "text": "Tengo noticias del proyecto."},
    {"label": "B1", "from": "bob", "text": "Hola Alice, ya me conecté."},
    {"label": "B2", "from": "bob", "text": "¿Qué noticias?"},
    {"label": "A4", "from": "alice", "text": "La clave del casillero es 4721."},
    {"label": "A5", "from": "alice", "text": "Y la reunión es el jueves a las 3."},
    {"label": "A6", "from": "alice", "text": "¿Te llegó todo?"},
    {"label": "B3", "from": "bob", "text": "Me llegó la clave, pero me falta un mensaje."},
    {"label": "B4", "from": "bob", "text": "¿Me lo repites?"},
    {"label": "A7", "from": "alice", "text": "La reunión es el jueves a las 3."},
    {"label": "B5", "from": "bob", "text": "Perfecto, allá nos vemos."},
    {"label": "A8", "from": "alice", "text": "No se lo cuentes a nadie."},
    {"label": "B6", "from": "bob", "text": "Descuida, ya nadie más puede leer esto."}
  ]
}
```

### 5.17 Puntos de entrada de Eve y de los clientes (Santiago)

Lo que las pruebas de Juan arrancan sin consola:

```python
# server.py
class RelayServer:
    def __init__(self, log_path: Path, drop: frozenset[int] = frozenset(),
                 shuffle: bool = False, evil: str | None = None,
                 victim: str = "bob") -> None: ...
    async def handler(self, websocket) -> None: ...
async def start(relay: RelayServer, host: str, port: int): ...  # websockets server; port 0 picks a free port

# client.py
class ChatClient:
    def __init__(self, user: str, server_url: str, state_dir: Path) -> None: ...
    async def connect(self) -> None: ...                     # hello, and register if Eve does not know the user or the identity is new
    async def send_text(self, to: str, text: str) -> None: ...
    async def next_message(self) -> tuple[str, str]: ...     # (sender, plaintext)
    async def safety_number(self, peer: str) -> str: ...
    async def close(self) -> None: ...

# attacker.py
@dataclass(frozen=True)
class AttackRow:
    msg_id: int
    sender: str
    readable: bool
    plaintext: str | None
    reason: str

def attack(state_path: Path, log_path: Path, victim: str, peer: str) -> list[AttackRow]: ...
def follow(state_path: Path, log_path: Path, victim: str, peer: str, out_path: Path,
           script_path: Path | None = None, stop: threading.Event | None = None) -> None: ...

# dashboard.py
def iter_events(log_paths: list[Path], follow: bool = False) -> Iterator[dict]: ...
    # each event gets "source": "server" or "attack"
def replay_events(folder: Path, speed: float = 1.0) -> Iterator[dict]: ...  # "source" too
def make_server(logs_dir: Path, script_path: Path, port: int = 8080,
                replay: Path | None = None, speed: float = 1.0) -> ThreadingHTTPServer: ...
```

El argumento `victim` de `RelayServer` (la víctima de `--evil swap-bundle`, que la sección 6.7 ya pedía) y el campo `source` de los eventos del panel se añadieron al preparar el paso Santiago 3 y se confirmaron en la sesión de contrato (Común 1).

## 6. Diseño de cada componente

### 6.1 Llavero (Daniel)

- `IdentityKeyPair.generate()` crea $IK^{dh}$ e $IK^{sig}$ y la firma de vinculación (desviación D1).
- Al registrarse, Bob crea una $SPK$ con `new_signed_prekey`, la firma con $IK^{sig}$ sobre $\mathrm{Encode}(SPK)$ y la publica con su identificador.
- `new_one_time_prekeys(count)` crea $OPK$ con identificadores crecientes; el cliente sube $20$ al registrarse y repone $20$ cuando recibe `prekeys_low`.
- **La $SPK$ es además el primer par de trinquete de Bob** (sección 7.1 del doble trinquete): `Session.accept` pasa su privada a `DoubleRatchet.init_bob`.

### 6.2 Saludo inicial con X3DH (Daniel)

**Lo que calcula Alice** al recibir el paquete de Bob:

1. Comprueba la firma de vinculación y $\mathrm{Sig}\left(IK^{sig}_B, \mathrm{Encode}(SPK_B)\right)$; si alguna falla, aborta con `SignatureError`.
2. Genera el par efímero $EK_A$.
3. Calcula

$$
\begin{aligned}
DH_1 &= DH\left(IK^{dh}_A, SPK_B\right), & DH_2 &= DH\left(EK_A, IK^{dh}_B\right),\\
DH_3 &= DH\left(EK_A, SPK_B\right), & DH_4 &= DH\left(EK_A, OPK_B\right),
\end{aligned}
$$

donde $DH_4$ solo existe si el paquete trae preclave de un solo uso, y

$$
SK = \mathrm{HKDF}\left(\mathrm{salt} = 0^{32},\ \mathrm{ikm} = F \parallel DH_1 \parallel DH_2 \parallel DH_3 \parallel DH_4,\ \mathrm{info} = \texttt{E2EChat\_X3DH},\ L = 32\right),
$$

con $0^{32}$ los $32$ bytes nulos y $F$ los $32$ bytes `0xFF`, que en la especificación separan los dominios de X3DH y XEdDSA. Con dos claves no hace falta, pero se conserva para seguir la especificación al pie de la letra.

4. Suelta la privada de $EK_A$ y las salidas $DH_i$.
5. Forma $AD = \mathrm{id}(A) \parallel \mathrm{id}(B)$ con las identidades públicas de $65$ bytes.
6. Devuelve $SK$, $AD$ y el `InitialHeader` ($IK_A$, $EK_A$, el identificador de $SPK_B$ y el de $OPK_B$).

$DH_1$ y $DH_2$ dan la autenticación mutua y $DH_3$ y $DH_4$, el secreto hacia adelante (sección 3.3 de X3DH). La autenticación es implícita, como en MQV: nadie firma los mensajes, y quien no tenga las privadas de identidad no llega a $SK$.

**Lo que hace Bob** con el primer mensaje de Alice:

1. Si ya tiene una sesión con Alice creada por el mismo $EK_A$, el mensaje es uno de los que Alice repite con el encabezado inicial (sección 6.4): lo descifra con esa sesión y no vuelve a ejecutar X3DH.
2. Si no, carga las privadas de $IK_B$, de la $SPK$ indicada y de la $OPK$ indicada. Si alguna ya no existe, rechaza el mensaje con `UnknownPreKeyError`: es una repetición o un mensaje demasiado viejo.
3. Calcula los mismos $DH_i$ con los papeles cambiados, por ejemplo $DH_1 = DH\left(SPK_B, IK^{dh}_A\right)$ con la privada de $SPK_B$, y de ellos $SK$ y $AD$.
4. Inicializa el doble trinquete con `init_bob(SK, SPK_B)` y descifra el mensaje.
5. **Solo si descifra**, borra la $OPK$ (`consume_one_time_prekey`) y guarda la sesión. Si no, descarta $SK$ (sección 3.4 de X3DH).

### 6.3 Doble trinquete (Juan)

**Estado de cada parte** (sección 3.2 de la especificación):

| Campo en el código | Notación | Contenido |
|---|---|---|
| `DHs` | $DH_s$ | Par de trinquete propio vigente (privada y pública). |
| `DHr` | $DH_r$ | Clave pública de trinquete del otro. |
| `RK` | $RK$ | Clave raíz, $32$ bytes. |
| `CKs`, `CKr` | $CK_s$, $CK_r$ | Claves de cadena de envío y de recepción, $32$ bytes o `None`. |
| `Ns`, `Nr` | $N_s$, $N_r$ | Números de mensaje en las cadenas de envío y de recepción. |
| `PN` | $PN$ | Longitud de la cadena de envío anterior. |
| `MKSKIPPED` | | Claves de mensajes saltados, indexadas por $(DH_r, N)$ (sección 6.4). |

**Las dos funciones de derivación.** La cadena raíz avanza con cada Diffie-Hellman nuevo:

$$
\left(RK_{j+1},\ CK\right) = \mathrm{HKDF}\left(\mathrm{salt} = RK_j,\ \mathrm{ikm} = DH\left(DH_s, DH_r\right),\ \mathrm{info} = \texttt{E2EChat\_Ratchet},\ L = 64\right),
$$

partiendo los $64$ bytes en dos mitades. Las cadenas de envío y de recepción avanzan con cada mensaje:

$$
MK_i = \mathrm{HMAC}_{CK_i}\left(\texttt{0x01}\right), \qquad CK_{i + 1} = \mathrm{HMAC}_{CK_i}\left(\texttt{0x02}\right).
$$

Error clásico que hay que evitar: en `KDF_RK` la clave raíz es la **sal** y la salida de Diffie-Hellman el **material**, no al revés. Una prueba unitaria fija el orden (sección 7.2).

**Inicialización** (sección 3.3). Alice, con $SK$ y la $SPK$ de Bob como $DH_r$, genera $DH_s$ y calcula $\left(RK, CK_s\right) = \mathrm{KDF\_RK}\left(SK, DH(DH_s, DH_r)\right)$. Bob toma $DH_s = SPK_B$, $RK = SK$ y deja sus cadenas vacías: no envía hasta recibir el primer mensaje de Alice.

**Cifrado** (sección 3.4):

```python
def encrypt(self, plaintext: bytes, ad: bytes) -> tuple[Header, bytes]:
    self.CKs, mk = kdf_ck(self.CKs)          # symmetric ratchet step on the sending chain
    header = Header(public_bytes(self.DHs), self.PN, self.Ns)
    self.Ns += 1
    return header, seal(mk, plaintext, concat(ad, header))   # seal: section 6.5
```

**Descifrado** (sección 3.5), con la copia que lo hace transaccional:

```python
def decrypt(self, header: Header, ciphertext: bytes, ad: bytes) -> bytes:
    work = self._copy()                        # all changes go to a copy first
    mk = work._skipped_key(header)             # message that was skipped earlier?
    if mk is None:
        if header.dh != work.DHr:              # new ratchet key from the peer
            work._skip_message_keys(header.pn) # keep keys of the old chain still missing
            work._dh_ratchet(header)
        work._skip_message_keys(header.n)      # keep keys of this chain still missing
        work.CKr, mk = kdf_ck(work.CKr)
        work.Nr += 1
    plaintext = open_sealed(mk, ciphertext, concat(ad, header))  # raises DecryptionError
    self._commit(work)                         # only now the state changes
    return plaintext

def _dh_ratchet(self, header: Header) -> None:
    self.PN, self.Ns, self.Nr = self.Ns, 0, 0
    self.DHr = header.dh
    self.RK, self.CKr = kdf_rk(self.RK, dh(self.DHs, self.DHr))   # receiving chain
    self.DHs = generate_dh()                                         # fresh pair: the healing step
    self.RK, self.CKs = kdf_rk(self.RK, dh(self.DHs, self.DHr))   # new sending chain

def _skip_message_keys(self, until: int) -> None:
    if self.Nr + MAX_SKIP < until:
        raise TooManySkippedError(until - self.Nr)
    if self.CKr is not None:
        while self.Nr < until:
            self.CKr, mk = kdf_ck(self.CKr)
            self.MKSKIPPED[(self.DHr, self.Nr)] = mk
            self.Nr += 1
```

**Serialización.** `to_dict` guarda todo en base64, incluida la privada de $DH_s$ y las claves saltadas, porque es lo que un teléfono guarda en disco y lo que Eve roba.

### 6.4 Mensajes desordenados o perdidos, desde el principio (Juan, Daniel y Santiago)

Un mensaje puede llegar antes que otro anterior, perderse, o llegar dos veces. Si el diseño no lo prevé, un solo mensaje perdido desincroniza la sesión para siempre: el receptor avanza su cadena una vez, obtiene la clave equivocada y ya no descifra nada más. Se subsana desde el principio porque la solución no es un módulo aparte, sino cinco decisiones de diseño, una en cada capa, que cuestan poco si se toman antes de escribir el código y mucho si se añaden después.

| Mecanismo | Dónde | Qué resuelve |
|---|---|---|
| $n$ y $pn$ en el encabezado | `ratchet.py`, `envelope.py` | El receptor sabe qué clave usar y cuántas saltar, aunque el mensaje llegue antes que los anteriores o ya en otro turno. Como el encabezado es dato asociado, Eve no puede cambiar $n$ ni $pn$ para confundirlo. |
| Claves saltadas (`MKSKIPPED`) | `ratchet.py` | Al saltar, el receptor guarda las claves de los mensajes que faltan y las usa, y las borra, cuando esos mensajes llegan. |
| Descifrado transaccional | `ratchet.py` | Un mensaje alterado, repetido o imposible no deja la sesión a medias: todo se calcula sobre una copia que solo se adopta si el descifrado tiene éxito. |
| Encabezado inicial repetido | `session.py` | Alice adjunta el `InitialHeader` a todos sus mensajes hasta recibir la primera respuesta de Bob (sección 7.1 del doble trinquete): si el primero se pierde, cualquiera de los siguientes establece la sesión. |
| Entrega «al menos una vez» y descarte de duplicados | `server.py`, `client.py` | Eve borra un mensaje de la cola solo con el `ack`, así que una caída no lo pierde; el cliente descarta por `msg_id` lo que ya procesó (reglas R2 y R3 de la sección 6.8). |

**Ejemplo**, el de la sección 2.6 de la especificación con otros números. Bob envía B1 y B2 con su clave de trinquete $b_1$, recibe un mensaje de Alice, gira el trinquete y envía B3 con su clave nueva $b_2$. B2 se pierde. Cuando llega B3, su encabezado trae la clave $b_2$, $pn = 2$ y $n = 0$. Alice solo había recibido B1, así que antes de girar su trinquete guarda la clave de B2 bajo $(b_1, 1)$, y después descifra B3. Si B2 llega más tarde, encuentra su clave guardada, la usa y la borra.

**Lo que cuesta**, y hay que decirlo en el informe:

- **Cada clave guardada es una excepción al secreto hacia adelante.** Mientras está guardada, quien robe el estado puede leer ese mensaje si lo grabó. En la demostración es el mensaje A5, que Eve pierde a propósito y después lee con el estado robado de Bob (sección 6.9).
- **Un remitente malicioso podría forzar mucho trabajo** con un $n$ enorme. Por eso hay un tope de `MAX_SKIP` $= 1000$ claves por cadena y de $2000$ por sesión.
- **Las claves guardadas no pueden vivir para siempre.** Se borran las de cadenas que quedaron $5$ pasos de Diffie-Hellman atrás (sección 8.4 del doble trinquete).

**Cómo se prueba y cómo se muestra.** Con las pruebas de entregas permutadas y con pérdidas de la sección 7.3, y en vivo con las opciones `--drop K` y `--shuffle` de Eve (sección 6.7).

### 6.5 Sobre del mensaje (Juan)

$$
k \parallel \nu = \mathrm{HKDF}\left(\mathrm{salt} = 0^{32},\ \mathrm{ikm} = MK,\ \mathrm{info} = \texttt{E2EChat\_MessageKeys},\ L = 44\right),
$$

con $k$ de $32$ bytes y $\nu$ de $12$, y

$$
c = \mathrm{AES\text{-}GCM}_k\left(\nu,\ m,\ \mathrm{CONCAT}(AD, h)\right).
$$

El encabezado $h$ viaja en claro pero autenticado: si Eve cambia un bit de la clave de trinquete, de $pn$ o de $n$, el descifrado falla. Los datos asociados de X3DH entran en todos los mensajes, de modo que un mensaje no se puede trasplantar a la conversación de otro par de identidades.

### 6.6 Números de seguridad (Daniel)

**El problema que resuelven.** X3DH autentica con las claves de identidad, pero Alice recibe la identidad de Bob **a través de Eve**. La firma de la preclave solo prueba que la preclave pertenece a quien tiene esa identidad. Si Eve sustituye el paquete entero por uno suyo (su identidad, su preclave y sus firmas), todo verifica: Alice cree que habla con Bob, pero cifra para Eve. Ningún paso del protocolo lo detecta. Es el intermediario del problema 1 de la propuesta.

**La solución.** Alice y Bob comparan un resumen corto de las dos identidades por un canal que Eve no controla: en persona. Si coincide, nadie está en medio.

**El algoritmo**, el de libsignal, reproducido en este equipo contra su vector de prueba:

1. Para cada parte, con su identidad pública $K$ de $65$ bytes y su identificador estable $u$ (el nombre de usuario en UTF-8): $H_0 = \mathrm{SHA\text{-}512}\left(\texttt{0x0000} \parallel K \parallel u \parallel K\right)$ y $H_{i} = \mathrm{SHA\text{-}512}\left(H_{i - 1} \parallel K\right)$ para $i = 1, \dots, 5199$.
2. De los primeros $30$ bytes de $H_{5199}$, seis bloques de $5$ bytes; cada uno, leído como entero *big endian*, se reduce módulo $100\,000$ y se escribe con $5$ cifras. Salen $30$ cifras por parte.
3. El número de seguridad son las $60$ cifras de las dos partes, la menor primero, de modo que Alice y Bob ven el mismo. En la consola se muestra en doce grupos de cinco cifras con `/safety`.

Las $5200$ vueltas encarecen el ataque de buscar una identidad falsa cuyas cifras coincidan: ese ataque ya pide del orden de $10^{30}$ intentos, y cada uno cuesta ahora $5200$ hashes. La función recibe $K$ como bytes, así que la prueba usa el vector de libsignal (claves de $33$ bytes, identificadores `+14152222222` y `+14153333333`, resultado `300354477692869396892869876765458257569162576843440918079131`) sin cambiar nada.

**La escena del intermediario.** Eve arranca en modo `--evil swap-bundle`, con una identidad y unas preclaves falsas generadas al arrancar con `mitm.FakeIdentity` (sección 5.12):

1. Alice pide el paquete de Bob y Eve le entrega el suyo, con el nombre de Bob. Todo verifica.
2. Alice escribe «Hola Bob». Eve recibe el mensaje y lo descifra con el mismo `Session.accept` que usaría Bob, pero con sus claves falsas; registra un evento `mitm_read` y **el panel muestra el texto en claro**. A Bob no le llega nada.
3. Alice ejecuta `/safety bob`, que usa la identidad que le dio Eve. Bob ejecuta `/safety alice`, que usa la identidad real de Alice, obtenida con `fetch_identity`. Se leen las cifras en voz alta, frente a frente, y no coinciden: descubren a Eve.

La escena se hace con estados nuevos (otra carpeta de estado en los tres computadores), para no mezclarla con la conversación principal.

### 6.7 Eve: el servidor (Santiago)

- **Estado en memoria**: `users` (identidad, preclave firmada y preclaves de un solo uso, todas públicas), `queues` (una cola por destinatario) y `connections` (usuarios conectados). Si Eve se reinicia lo pierde todo, y cada cliente se registra de nuevo al conectarse; por eso Alice y Bob se registran con la misma Eve de la demostración (sección 8.1).
- **Entrega**: al recibir `send`, Eve asigna `msg_id` y la hora, escribe el evento `stored` en `server_log.jsonl` y entrega el mensaje si el destinatario está conectado; si no, lo deja en la cola. Lo borra de la cola solo con el `ack`: entrega «al menos una vez» (sección 6.4).
- **Paquetes**: `fetch_bundle` devuelve la preclave firmada y **saca** una preclave de un solo uso (sección 3.3 de X3DH). Si quedan menos de $5$, Eve envía `prekeys_low` al dueño. `fetch_identity` devuelve solo la identidad.
- **Registro de lo que ve**: cada evento de la sección 5.9 va a `server_log.jsonl`. Es el «tráfico grabado» del atacante y lo que dibuja el panel.
- **Opciones**:
  - `--host` y `--port`: `0.0.0.0` y `8765` en el montaje de tres computadores; `127.0.0.1`, que es el valor por omisión, en el de respaldo.
  - `--log`: el registro, por omisión `logs/server_log.jsonl`.
  - `--drop K`: pierde el mensaje número $K$ en orden de llegada (los `msg_id` se numeran desde $1$), **después de registrarlo**: es un mensaje que Eve vio pasar pero no entregó. En el guion de la sección 6.9, A5 es el séptimo.
  - `--shuffle`: entrega la cola en orden aleatorio.
  - `--evil swap-bundle` y `--victim`: la escena del intermediario de la sección 6.6, contra la víctima indicada (por omisión, `bob`).

### 6.8 Clientes de Alice y Bob (Santiago)

**Uso**: `python -m e2echat.client alice --server ws://192.168.x.y:8765`, con `--state-dir` para usar otra carpeta de estado (la escena del intermediario usa `state-mitm`). Órdenes de la consola, además de `/help`:

| Orden | Efecto |
|---|---|
| texto sin barra | Lo envía al contacto actual. |
| `/chat bob` | Elige contacto; si no hay sesión, pide el paquete y la crea. |
| `/safety bob` | Muestra el número de seguridad con Bob. |
| `/state` | Resumen del estado: $N_s$, $N_r$, $PN$, claves saltadas y las primeras cifras de $RK$, $CK_s$ y $CK_r$. |
| `/quit` | Guarda y sale. |

**Archivo de estado** `state/<usuario>.json`: identidad (con las privadas), almacén de preclaves, la sesión activa y las archivadas de cada contacto, y los `msg_id` ya procesados y los enviados (formato en la sección 5.15). Se escribe de forma atómica: a un temporal y después `os.replace`. Así, **una copia del archivo hecha en cualquier momento es coherente**, que es lo que permite que Eve lo robe con una memoria USB mientras el cliente de Bob sigue abierto.

**Reglas de persistencia**, que son parte del diseño de seguridad:

- **R1. Guardar antes de enviar.** Si el cliente cae después de enviar y antes de guardar, al reiniciar repetiría $CK_s$ y cifraría otro texto con la misma clave y el mismo nonce: la falla de la Proposición 103 (desviación D2). Guardando antes, lo peor es un mensaje que no salió, que el receptor ve como saltado.
- **R2. Descifrar, guardar y después enviar el `ack`.** Si cae antes de guardar, Eve reentrega y el mensaje se descifra de nuevo desde el estado viejo.
- **R3. Descartar duplicados por `msg_id`.** Si cae entre guardar y el `ack`, la reentrega ya no descifraría (su clave se borró); el cliente la reconoce y la descarta en silencio.

### 6.9 El atacante de Eve (Santiago, con el espejo de Juan)

**Entrada**: la copia robada de `state/bob.json` y el registro `server_log.jsonl`. **Salida**: una tabla en consola y el registro `attack_log.jsonl` con un evento `attempt` por mensaje, con su `reason`. El atacante es **pasivo** después del robo: repite la lógica de recepción de Bob sobre una copia del estado, en las dos direcciones, sin inyectar nada. Esa lógica es el espejo de Juan (`mirror.py`, sección 5.13); `attacker.py`, de Santiago, lee el registro, carga el estado robado, le pasa cada mensaje al espejo, escribe lo que este responde y añade la comparación de `baselines.py`. Un mensaje es anterior al robo si su `msg_id` no pasa del mayor que Bob había procesado o enviado (sección 5.15). Si el estado robado tiene sesiones archivadas con la víctima, el atacante le da un espejo a cada una y prueba cada mensaje con la activa y después con ellas, como el cliente: Eve usa todo lo que el estado guarda. Tiene dos modos:

- `python -m e2echat.attacker --state robado/bob.json --log logs/server_log.jsonl --victim bob --peer alice`: intenta todo lo grabado hasta ese momento;
- con `--follow`, además, intenta cada mensaje nuevo en cuanto Eve lo registra y escribe `attack_log.jsonl` (o el archivo de `--out`); con `--comparison demo/guion.json` añade las celdas de la comparación. Es el modo de la demostración en vivo.

**Escenario principal**, el mismo para la prueba automática y para la demostración: Alice envía A1 a A3, Bob responde B1 y B2, Alice envía A4, A5 (que Eve pierde con `--drop`) y A6; **Eve roba el estado de Bob**; Bob envía B3 y B4, Alice A7, Bob B5, Alice A8 y Bob B6. Resultados esperados, por columnas según el diseño:

| Mensajes | Momento | Clave fija | Solo trinquete simétrico | Doble trinquete |
|---|---|---|---|---|
| A1 a A4, A6, B1, B2 | Antes del robo | Legibles | Ilegibles | Ilegibles |
| A5, perdido y con su clave guardada como saltada | Antes del robo | Legible | Legible | Legible |
| B3, B4 | Después, cadena de envío vigente de Bob | Legibles | Legibles | Legibles |
| A7 | Después, primera respuesta de Alice | Legible | Legible | Legible |
| B5, A8, B6 | Después de que Bob genera un par nuevo | Legibles | Legibles | **Ilegibles** |

La columna del doble trinquete se comprobó con una implementación mínima de la especificación en este equipo, con este mismo guion. Las otras dos salen de `baselines.py`: `StaticKeySession` cifra todo con una clave derivada de $SK$, y `SymmetricRatchetSession` tiene las dos cadenas simétricas sin trinquete de Diffie-Hellman, que es la variante B del proyecto 17 por sí sola. Las tres columnas juntas dicen lo esencial: el trinquete simétrico protege el pasado, el de Diffie-Hellman cura el futuro.

Por qué A7 todavía se lee: al recibir B3, Alice hace su paso de Diffie-Hellman con su par nuevo y la clave de trinquete **vigente de Bob**, cuya privada Eve robó, y la pública de Alice viaja en el encabezado de A7. La conversación se cura cuando Bob recibe A7 y genera un par que Eve nunca vio: hace falta un ida y vuelta completo. Si Eve fuera activa después del robo, podría suplantar a Bob y mantenerse en medio para siempre (sección 8.2 del doble trinquete); la seguridad poscompromiso es contra un adversario que solo escucha.

**Lo que Eve sí ve**, para la discusión de metadatos:

| Ve | No ve |
|---|---|
| Quién escribe a quién, cuándo y con qué tamaño | El texto de los mensajes |
| Las identidades públicas y las claves efímeras de X3DH | $SK$, $RK$ y las claves de cadena y de mensaje |
| Las claves públicas de trinquete: cada cambio marca un cambio de turno | Las privadas de trinquete |
| $pn$ y $n$: cuántos mensajes hubo en cada turno | |
| Las direcciones IP de Alice y Bob | |

### 6.10 El panel web de Eve (Santiago)

Es la interfaz web de la propuesta, puesta en la pantalla que se proyecta. Muestra en vivo lo que Eve ve y lo que consigue leer.

**La regla que lo hace honesto.** El panel solo muestra lo que Eve tiene de verdad: los dos registros de su computador y el estado robado. **Nunca recibe nada de los computadores de Alice o de Bob.** Para que el público compare, carga el guion de la demostración (`demo/guion.json`), rotulado como «guion, no lo conoce Eve»: al lado de cada mensaje que Eve no pudo leer se ve lo que decía.

**Los paneles**, en orden de prioridad:

| Panel | Qué muestra | Qué concepto enseña | Fase |
|---|---|---|---|
| 1. Línea de tiempo | Una tarjeta por mensaje con su encabezado ($n$, $pn$ y la clave de trinquete abreviada), el texto cifrado en base64, el tamaño y la hora; un color por clave de trinquete; la cola mientras Bob está desconectado; A5 marcado como perdido | Asincronía; metadatos; **cada cambio de color es un paso del trinquete de Diffie-Hellman**, visto desde fuera | 1 |
| 2. El robo, en vivo | Al cargar el estado de Bob, las tarjetas del pasado se marcan ilegibles salvo A5; después, cada mensaje nuevo se marca al llegar, con la explicación de su `reason`; al primer ilegible, el aviso «Eve perdió el hilo: clave de trinquete nueva» | Secreto hacia adelante y seguridad poscompromiso, en el momento en que ocurren | 1 |
| 3. Las cadenas | La cadena raíz y las de envío y de recepción como cajas encadenadas: llenas las claves que Eve conoce o puede derivar, vacías las que no | Por qué no se puede ir hacia atrás (HMAC es de una sola vía) y dónde se corta la cadena (el Diffie-Hellman nuevo) | 2 |
| 4. El paquete de Bob | Lo que Bob publicó, el contador de preclaves de un solo uso bajando, y el esquema de los cuatro Diffie-Hellman con las claves públicas que Eve ve | Problema 1 y X3DH | 2 |
| 5. La comparación | Las tres columnas de la sección 6.9, marcándose mensaje a mensaje | Problemas 2 y 3; variante B frente al doble trinquete | 1 |
| 6. El intermediario | Aviso de «Eve en medio» y el mensaje de Alice descifrado (evento `mitm_read`) | Por qué hacen falta los números de seguridad | 1 |

El panel 3 se dibuja con los eventos `attempt` y los encabezados registrados; no pide datos nuevos, pero sí que Juan revise que la lógica del dibujo coincide con la del trinquete.

**Cómo se construye.**

```
server.py   -> server_log.jsonl   (what passes through Eve)
attacker.py -> attack_log.jsonl   (what Eve could read, and why)
dashboard.py: serves dashboard/ on 127.0.0.1:8080 and streams both logs
              to the page with Server-Sent Events
panel.js:     draws the events; no cryptography in the browser
```

- **Sin criptografía en el navegador.** Todo lo calcula Python; la página solo dibuja eventos.
- **Solo en `127.0.0.1`.** Si el panel escuchara en la red del hotspot, cualquiera conectado podría abrirlo.
- **Biblioteca estándar y JavaScript simple**: `http.server` sirve los archivos y un flujo de *Server-Sent Events*, que el navegador lee con `EventSource`. No hay nada que instalar ni que compilar.
- **Modo de repetición**: `python -m e2echat.dashboard --replay ensayo/ --speed 2` reproduce los registros de un ensayo guardado. Sirve de respaldo si la red falla en el salón.
- **Si el panel falla**, el atacante de consola sigue funcionando y la demostración no se cae.

**Coste**: unas $80$ líneas de Python y de $300$ a $400$ de HTML, CSS y JavaScript; la fase 1 es la mayor parte del trabajo y la fase 2 añade los dos paneles restantes. Todo es de Santiago.

## 7. Plan de pruebas

**Las pruebas son de Juan.** Las escribe a partir del contrato de la sección 5, casi todas antes que el código que prueban, y revisa cualquier prueba que otro agregue; el catálogo completo, con el nombre de cada función de prueba, está en su plan. Quien implementa un módulo lo da por terminado cuando pasan sus pruebas, y si cree que una prueba exige algo distinto del contrato, lo discute con Juan antes de cambiar el código o la prueba.

### 7.1 Vectores de prueba conocidos

Fijan que los envoltorios usan bien la biblioteca: orden de los argumentos, codificación y longitudes. Los seis se ejecutaron en este equipo con `cryptography` 50.0.2 y pasan; los valores están en la sección 6 del plan de Daniel.

| Prueba | Fuente | Qué fija |
|---|---|---|
| X25519: claves públicas y secreto compartido de Alice y Bob | RFC 7748, sección 6.1 | `dh`, `public_bytes` y el orden de los bytes |
| Ed25519: clave pública y firma del mensaje vacío | RFC 8032, sección 7.1, prueba 1 | `sign`, `verify` |
| HKDF-SHA-256 | RFC 5869, apéndice A.1 | `hkdf_sha256` y que la sal sea la sal |
| HMAC-SHA-256 | RFC 4231, caso 2 | `hmac_sha256`, la base de `KDF_CK` |
| SHA-512 de `abc` | Ejemplo de la norma FIPS 180 | `sha512`, la base de los números de seguridad |
| Números de seguridad, versión 1, $5200$ iteraciones | Prueba `fingerprint_test_v1` de libsignal | `fingerprint.py` |

### 7.2 Pruebas unitarias por módulo

- **`keys`**: la firma de vinculación verifica y falla si se cambia $IK^{dh}$; `consume_one_time_prekey` borra y una segunda llamada lanza `UnknownPreKeyError`; `to_dict` y `from_dict` son inversas.
- **`x3dh`**: la misma $SK$ en los dos lados con y sin $OPK$; `SignatureError` con la $SPK$ cambiada, con la firma cambiada y con la vinculación cambiada; $SK$ distinta si cambia cualquiera de las cuatro claves; $AD$ de $130$ bytes con el orden Alice y luego Bob.
- **`ratchet`**:
  - ida y vuelta de $100$ mensajes alternando turnos de longitud aleatoria;
  - `KDF_RK` con la sal y el material intercambiados da otra salida (fija el orden);
  - `KDF_CK` con `0x01` y `0x02` da claves distintas;
  - un mensaje alterado lanza `DecryptionError` y deja el estado idéntico (comparar `to_dict` antes y después);
  - `TooManySkippedError` cuando $n$ supera $N_r$ en más de `MAX_SKIP`;
  - `to_dict` y `from_dict` a mitad de una conversación, y la conversación sigue.
- **`envelope`**: `Header.from_bytes(h.to_bytes()) == h`; `CONCAT` distingue `(ad, header)` de cualquier otra partición.
- **`session`**: Alice envía tres mensajes antes de que Bob se conecte, y Bob los recibe en cualquier orden; el segundo `InitialHeader` no vuelve a ejecutar X3DH; la $OPK$ se borra solo tras un descifrado correcto.
- **`fingerprint`**: el vector de libsignal; el mismo número en los dos sentidos; un número distinto si cambia cualquiera de las dos identidades.
- **`server`**: una preclave de un solo uso por paquete; `prekeys_low` por debajo de $5$; el mensaje sigue en la cola hasta el `ack`; `--drop` registra antes de perder.

### 7.3 Entregas permutadas y con pérdidas (`test_ratchet_delivery.py`)

Con un generador aleatorio de semilla fija, para que cada fallo se pueda repetir: se genera un guion de envíos de Alice y de Bob y una permutación de las entregas, con pérdidas y con duplicados, sin pasar de `MAX_SKIP`. Propiedades: todo mensaje entregado se descifra y da su texto plano; todo mensaje entregado dos veces falla la segunda sin cambiar el estado; y tras una pérdida la sesión sigue funcionando. Se repite con cientos de semillas.

### 7.4 Pruebas de seguridad (`test_security.py`)

- **Secreto hacia adelante**: tras descifrar un mensaje, su clave ya no se puede reconstruir desde el estado. Se comprueba buscando la clave de mensaje y la clave de cadena anterior entre los bytes de `to_dict`, y descifrando el texto grabado con un atacante construido sobre esa copia.
- **Seguridad poscompromiso**: el guion de la sección 6.9, con la columna del doble trinquete como valor esperado y los `reason` de cada fila.
- **Comparación**: el mismo guion con `StaticKeySession` y `SymmetricRatchetSession`, con sus columnas como valores esperados.
- **Integridad**: cambiar cada uno de los $40$ bytes del encabezado y un byte del texto cifrado; todos fallan y el estado no cambia.
- **Repetición**: entregar dos veces el mismo mensaje y el mismo mensaje inicial.
- **Firma de la preclave**: un paquete con la $SPK$ sustituida aborta con `SignatureError`.
- **Paquete sin preclave de un solo uso**: la sesión se establece con tres Diffie-Hellman.
- **Intermediario**: con el modo `swap-bundle`, Eve lee el primer mensaje de Alice y los números de seguridad de Alice y de Bob no coinciden.

### 7.5 Integración

1. **En un proceso** (hito 2): dos objetos `Session` y una lista que hace de Eve. Es la prueba que el consejo de la propuesta pide antes de meter la red.
2. **Por red en un computador** (antes del hito 3): `pytest-asyncio` levanta a Eve en un puerto libre de `127.0.0.1` y dos clientes sin consola; se repite el guion de la sección 6.9 por la red y el atacante lee `server_log.jsonl`.
3. **En los tres computadores** (antes del hito 3, a mano, en los ensayos Común 4 y Común 5): el guion completo sobre el hotspot, con el panel abierto. Los registros del mejor ensayo se guardan para el modo de repetición.
4. **Panel** (`test_dashboard.py`): el flujo de eventos sale en orden y completo, en vivo y en modo de repetición.

### 7.6 Cómo se ejecutan

```powershell
python -m pytest -q
```

```powershell
python -m pytest tests/test_security.py -v
```

Regla del grupo: no se fusiona una rama con pruebas fallando, y cada función nueva del núcleo llega con su prueba, escrita o revisada por Juan.

## 8. Demostración en vivo

### 8.1 Preparación

**Antes de la presentación, y si se puede en el mismo salón:**

- instalar con `scripts/install.ps1` en los tres computadores y correr `pytest` en los tres; en el de Eve, además, Wireshark con Npcap (sección 4.5);
- dejar estados nuevos: apartar `state/` y `state-mitm/` en los computadores de Alice y de Bob, y en el de Eve apartar `logs/` y `logs-mitm/` y crear `robado/` (las órdenes están en el README);
- encender el hotspot, conectar los tres, anotar la IP del computador de Eve, abrir el puerto y probar `Test-NetConnection` desde Alice y desde Bob (sección 4.3);
- revisar el adaptador HDMI del proyector con el computador de Eve;
- hacer un ensayo completo y guardar sus registros para el modo de repetición.

**Quince minutos antes**: hotspot encendido, los tres conectados, Eve arrancada con `--drop 7` (el mensaje A5), Alice y Bob registrados con esa misma Eve (cada uno se conecta una vez y sale con `/quit`), el panel abierto en pantalla completa, Wireshark capturando y la diapositiva del guion lista.

### 8.2 Guion (unos diez minutos)

El público ve la pantalla de Eve; Daniel (Alice) y Juan (Bob) leen en voz alta lo que escriben, y la diapositiva del guion tiene el texto de cada mensaje (sección 5.16).

1. **Bob está desconectado.** Alice le escribe A1 a A3; Eve guarda los mensajes. En el panel aparecen las tarjetas en la cola: base64 ilegible y metadatos.
2. **Bob se conecta**, recibe A1 a A3 y responde B1 y B2. En el panel cambia el color de la clave de trinquete con cada cambio de turno; en Wireshark se ven las tramas cruzando la red.
3. **Alice envía A4, A5 y A6.** Eve pierde A5: el panel lo marca como perdido. Cuando llega A6, Bob guarda la clave de A5 como saltada.
4. **El robo.** Juan deja el computador de Bob y se aleja. Santiago va con la memoria USB, copia `state/bob.json`, vuelve al computador de Eve, lo deja en `robado/bob.json` y arranca el atacante con `--follow`.
5. **El pasado.** En el panel, las tarjetas anteriores al robo se marcan ilegibles, salvo A5, que aparece con su texto y la explicación «clave saltada que Bob tenía guardada».
6. **Eve leyendo en directo.** Bob envía B3 y B4, y Eve los lee al llegar. Alice responde A7, y Eve también lo lee.
7. **La curación.** Bob recibe A7, genera su par nuevo y envía B5. En el panel aparece «ilegible» y el aviso «Eve perdió el hilo». Siguen A8 y B6, también ilegibles.
8. **La comparación.** El panel 5 muestra las tres columnas sobre el mismo guion.
9. **El intermediario.** Eve se reinicia con `--evil swap-bundle` y estados nuevos. Alice escribe «Hola Bob» y el panel lo muestra en claro. Alice y Bob, de pie al frente, se leen sus números de seguridad: no coinciden.

### 8.3 Captura en Wireshark

- En el computador de Eve, se captura en el adaptador **Wi-Fi**, con el filtro de captura `tcp port 8765`, y se mira con el de visualización `websocket`. Wireshark disecciona el WebSocket y muestra el texto JSON de cada trama.
- Qué señalar: las direcciones IP de Alice y de Bob, el `ciphertext` en base64, el encabezado de $40$ bytes (clave de trinquete, $pn$ y $n$) y los tamaños. Es lo mismo que el panel 1, visto desde la red.
- La captura del segundo ensayo completo (Común 5) quedó en `ensayo/captura.pcapng`, fuera de Git.

### 8.4 Plan de respaldo

- **Si la red falla en el salón**: se pasa al montaje de un solo computador, el de Eve, con Eve en `127.0.0.1` y los clientes de Alice y Bob en dos ventanas. Es el mismo código con otra dirección; Wireshark captura entonces en el adaptador de *loopback* de Npcap. No se ensayó: la red funcionó en los dos ensayos completos.
- **Si falla también eso**: el panel en modo de repetición con los registros del segundo ensayo completo, guardados en `ensayo/`. El video de respaldo no se grabó: no hizo falta.

## 9. Orden de trabajo

El trabajo no tiene calendario: cada integrante sigue sus pasos en orden, al ritmo que quiera, y puede hacer toda su parte de seguido. Solo obligan a esperar las dependencias de la sección 9.3: un paso que necesita algo de otro integrante no se cierra hasta que eso está en `main`, y mientras tanto se puede adelantar el siguiente contra el contrato. Lo que ya está hecho se resume en la sección 9.6.

Cada paso se nombra con su serie y su número: «Común 1» es el primero de los que se hacen entre los tres, «Daniel 3» el tercero de Daniel, y así «Juan 6» y «Santiago 13». Los pasos comunes están en la sección 9.1; los de cada integrante, con su detalle, en la sección «Tus pasos en orden» de su plan.

### 9.1 Pasos comunes

| Paso | Qué se hace | Necesita antes |
|---|---|---|
| Común 1 | **Sesión de contrato**. Se pensó para producir entre los tres la versión 1 del contrato antes que el código: `errors.py`, los módulos con sus firmas, sus docstrings y los cuerpos en `raise NotImplementedError`, las tablas de las secciones 5.8 y 5.9, el formato del estado (5.15), `demo/guion.json` (5.16) y los puntos de entrada (5.17). Como el código llegó antes, la hizo Santiago solo, con el visto bueno de Daniel y de Juan: repasó la sección 5 contra el código de `main` y confirmó los puntos que el código añadió (sección 9.6). Que `pytest` corre entero en los tres computadores se comprobó en el primer ensayo de red (Común 3). **Hecho el 10 de diciembre de 2026.** | Lo que Santiago prepara para la sesión (Santiago 3) |
| Común 2 | Reunión con el profesor, con las preguntas de la sección 9.5. **Se dio por terminado el 15 de diciembre de 2026.** | Común 1, para llevar el contrato |
| Común 3 | **Primer ensayo de red**: los tres en el hotspot; Alice y Bob conversan a través de Eve con la sesión real, que los clientes usan desde Santiago 13, y prueban `/safety`. Cada uno corre además `pytest` entero en su computador. **Hecho el 14 de diciembre de 2026.** | Los clientes con la sesión real (Santiago 13) y los números de seguridad (Daniel 6) |
| Común 4 | **Primer ensayo completo** en los tres computadores, con el guion de la sección 8.2 y el panel; Santiago guarda los registros en `ensayo/`. **Hecho el 14 de diciembre de 2026, salvo la captura de Wireshark en la red; sus registros no se guardaron, y `ensayo/` queda para el segundo ensayo (Común 5).** | La sesión real en los clientes (Daniel 10 y Santiago 13), el atacante (Santiago 15), la escena del intermediario y el panel, fase 1 (Daniel 12 y Santiago 16), y las pruebas de los clientes y de la integración (Juan 14) |
| Común 5 | Segundo ensayo completo, con la captura de Wireshark en la red (sección 8.3) y los registros guardados en `ensayo/`, que el primero no dejó; ensayo del montaje de un computador (sección 8.4); video de respaldo con el panel en modo de repetición. **Hecho el 15 de diciembre de 2026; el montaje de un computador y el video no hicieron falta.** | Común 4 |
| Común 6 | **Congelamiento del núcleo**: desde aquí solo se corrigen errores. **Se dio por terminado el 15 de diciembre de 2026.** | Común 5 y todas las pruebas de Juan (Juan 15) en verde en los tres computadores |
| Común 7 | Ensayo en el salón, si se puede: hotspot, proyector y adaptador HDMI. **Se dio por terminado el 15 de diciembre de 2026.** | Común 6 |
| Común 8 | Dos ensayos cronometrados, el segundo con las partes rotadas (sección 10.3). **Se dio por terminado el 15 de diciembre de 2026.** | El informe y las diapositivas (Santiago 18) y el panel terminado (Santiago 17) |
| Común 9 | Entrega y presentación; después, Santiago retira la regla `e2echat` del cortafuegos. **Se dio por terminado el 15 de diciembre de 2026.** | Común 8 |

### 9.2 Hitos

Cuatro hitos marcan el avance del grupo, en este orden y sin fecha.

| Hito | Se alcanza cuando | Pasos que lo cierran |
|---|---|---|
| 1. Contrato congelado | Las interfaces, los formatos de bytes, el protocolo de red y los eventos del panel están acordados y en el repositorio; los vectores RFC pasan. | Común 1, Juan 3 y Daniel 3 |
| 2. Criptografía en un proceso | Alice y Bob conversan con X3DH, el doble trinquete y los números de seguridad reales, con mensajes desordenados y perdidos, sin red; y, por la red, a través de Eve en los tres computadores, ya con la sesión real; `pytest` pasa entero en los tres computadores. | Daniel 8, Juan 9 y Común 3 |
| 3. Sistema completo | La demostración completa corre en los tres computadores con el panel, fase 1; el atacante produce su tabla y hay captura en Wireshark. Se congela el núcleo. | Común 4, Común 5 y Común 6 |
| 4. Entrega | Informe, diapositivas, segunda fase del panel y dos ensayos completos cronometrados, el segundo con los bloques rotados. | Santiago 17, Santiago 18, Común 8 y Común 9 |

El panel puede seguir cambiando después del congelamiento porque no toca el núcleo: es una vista sobre registros que ya existen.

### 9.3 Dependencias entre integrantes

Las entregas que otro espera. Quien entrega avisa en el grupo cuando su trabajo está en `main`, y si ve que se va a demorar, avisa a quien lo espera.

| Paso que entrega | Qué | Lo necesita |
|---|---|---|
| Santiago 1 | El repositorio con su esqueleto e `install.ps1` | Daniel y Juan, para preparar sus computadores (Daniel 1 y Juan 1) |
| Juan 3 | `conftest.py`, `test_primitives.py` y `test_encoding.py` | Daniel, para cerrar las primitivas (Daniel 3) |
| Daniel 3 | `primitives.py` y `encoding.py` | Juan, para el sobre y el trinquete (Juan 4 y Juan 6); Santiago, `encoding.py` para la sesión falsa (Santiago 5) |
| Juan 4 | `envelope.py`, con `Header` | Daniel, para la sesión (Daniel 7) |
| Juan 5 | `test_keys.py`, `test_x3dh.py` y `test_fingerprint.py` | Daniel, para el llavero, X3DH y los números (Daniel 4 a Daniel 6) |
| Daniel 4 | `keys.py` | Juan, para correr sus pruebas de X3DH (Juan 5); Santiago, para la sesión falsa (Santiago 5) y el registro de los clientes (Santiago 8) |
| Daniel 5 | `x3dh.py` | Juan, para las pruebas de la sesión (Juan 9) |
| Daniel 6 | `fingerprint.py` | Santiago, para `/safety` (Santiago 10 y Común 3) |
| Juan 6 | `ratchet.py`, con sus pruebas básicas | Daniel, para `session.py` (Daniel 7) |
| Santiago 7 | `server.py` | Juan, para `test_server.py` (Juan 13) |
| Daniel 8 | `session.py` | Santiago, para los clientes reales (Santiago 13); Juan, para el espejo y la comparación (Juan 10 y Juan 11) |
| Daniel 9 | `mitm.py` | Santiago, para `swap-bundle` (Santiago 16); Juan, para `test_mitm.py` (Juan 12) |
| Juan 10 | `mirror.py` | Santiago, para el atacante (Santiago 14) |
| Juan 11 | `baselines.py` | Santiago, para la comparación del panel (Santiago 15) |
| Juan 13 | `test_server.py` | Santiago, para cerrar Eve (Santiago 16) |
| Santiago 13, Santiago 15 y Santiago 16 | Los clientes con la sesión real, el atacante y el panel, fase 1 | Juan, para las pruebas de los clientes, de la integración, del atacante y del panel (Juan 14 y Juan 15) |

### 9.4 Reglas de trabajo

- Una reunión corta al alcanzar cada hito, para revisarlo y repartir los ajustes.
- Ramas con el nombre de quien las trabaja (`daniel/keys`, `juan/ratchet`, `santiago/server`), *pull request* hacia `main` y revisión de otro antes de fusionar. Revisan así: Daniel, el trinquete, el espejo, la comparación y el panel (este, desde el 15 de diciembre de 2026, lo revisa Santiago); Juan, a Eve, los clientes y el atacante; Santiago, el llavero, X3DH, la sesión, los números y el intermediario. Las pruebas de Juan las revisa el dueño del módulo que prueban. Así cada uno conoce por dentro una parte ajena antes de escribir el informe.
- Lo que cambia el contrato se discute antes de escribirse y se anota en este plan.
- Commits en español, con la forma `tipo: descripción` (`feat`, `fix`, `refactor`, `docs`, `test`).

### 9.5 Preguntas para la reunión con el profesor

1. ¿Acepta la unión de las variantes A y B con el trinquete de Diffie-Hellman añadido, y cómo se califica cada variante?
2. Duración y formato de la presentación de $60$ puntos; si la demostración en vivo es obligatoria y si el salón permite usar un hotspot propio.
3. Extensión y formato del informe; fecha de entrega de cada parte; cómo se entrega el código, y si basta el enlace al repositorio público.
4. Si acepta AES-GCM en lugar de la recomendación de la especificación (desviación D2) y las dos claves de identidad (D1).

La pregunta de qué pide el enunciado para cada variante ya no hace falta: el enunciado está resumido en la sección 2.2, y el proyecto no deja nada fuera.

### 9.6 Lo que ya está en `main`

Santiago adelantó sus pasos contra el contrato y los probó con sustitutos de los módulos de Daniel y de Juan mientras no estaban en el repositorio. Al 15 de diciembre de 2026, con todos los módulos de Daniel (Daniel 3 a Daniel 9), todas las pruebas de Juan (las de Juan 14 las escribió Santiago), la sesión real en los clientes (Santiago 13) y el contrato en su versión 2 en `main`, y con todos los pasos comunes terminados (Común 1 a Común 9), está esto:

| Paso | Qué hay en `main` | Lo que falta para cerrarlo |
|---|---|---|
| Santiago 1 y Santiago 2 | El esqueleto, `install.ps1`, `echo_check.py`; Wireshark instalado; Daniel y Juan ya son colaboradores | Nada: cerrados |
| Santiago 3 y Santiago 4 | `protocol.py` completo, `demo/guion.json` y las firmas de la sección 5.17 | Nada: cerrados. Sus puntos se confirmaron en la sesión de contrato (Común 1) |
| Santiago 5 a Santiago 7 | `fake_session.py` y `server.py` completo | Nada: cerrados. `test_server.py` pasa entero |
| Santiago 8 a Santiago 10 | `client.py`: estado, reglas R1 a R3, consola y `/safety` | Nada: cerrados |
| Santiago 11 y Santiago 12 | `dashboard.py` completo y el panel 1 | Nada: cerrados. Santiago revisó `session.py` y `mitm.py` (Daniel 8 y Daniel 9) con el resto de los módulos de Daniel, que cumplen el contrato, y les dio formato y documentación |
| Santiago 13 | `client.py` con la sesión real; el guion completo comprobado en un computador, con el atacante, el panel y la escena del intermediario | Nada: cerrado. Daniel repasó el guion en los ensayos (Daniel 10) |
| Santiago 14 | `attacker.py`: `attack()` y la tabla de consola | Nada: cerrado |
| Santiago 15 | Los paneles 2 y 5; en `attacker.py`, `follow`, `attack_log.jsonl` y la comparación | Nada: cerrado. Santiago revisó `test_attacker.py` y `test_dashboard.py` (Juan 15), les añadió las pruebas de nueve criterios que faltaban y arregló `test_replay_keeps_order`, que fallaba a veces en Windows |
| Santiago 16 | `--evil swap-bundle` en `server.py`, el panel 6 y lo que encontró `test_server.py` | Nada: cerrado. Wireshark capturó en la red el segundo ensayo completo (Común 5), sin ningún texto en claro; las cuatro pruebas de `swap-bundle` pasan |
| Santiago 17 | Los paneles 3 y 4, las vistas de la columna derecha y el README completo | Nada: cerrado. Santiago revisó el panel entero el 15 de diciembre de 2026, en lugar de Daniel 13 y Juan 16 y con el rediseño que Juan fusionó ese día; corrigió el primer renglón de las tarjetas en pantallas angostas y puso al día los criterios de la sección 11 de su plan. El panel 4 ya se había comprobado con el `initial` real |
| Santiago 18 | El informe completo y todas las diapositivas | Nada: cerrado. El 15 de diciembre de 2026 Santiago escribió el informe (cinco páginas), las once diapositivas y el guion del orador, en `docs/informe/` y `docs/presentacion/`, con el plan en `planes/Plan - Informe y diapositivas.md` |

Todos los pasos están cerrados: Santiago 18, el informe completo y todas las diapositivas, se cerró el 15 de diciembre de 2026, la víspera de la presentación. Para Daniel y Juan, esto significa:

- **Todo el código se importa y `pytest` corre entero**: $638$ pruebas, que pasan en los tres computadores (comprobado en el primer ensayo de red, Común 3).
- **Los clientes usan la sesión real desde Santiago 13**: ya nadie importa `fake_session.py`, y el primer ensayo de red (Común 3) se hizo con la criptografía real. `test_client.py` y `test_integration.py` (Juan 14) los prueban sobre una Eve en `127.0.0.1`: las reglas R1 a R3, el reinicio de los clientes y de Eve, y el guion entero por la red con el atacante sobre el registro.
- **Ese código ya usa los nombres del contrato tal cual** (secciones 5.1, 5.3, 5.6, 5.7 y 5.12): cambiar una firma de esas secciones obliga a cambiar también el código de Santiago.
- **Lo que el contrato no fijaba, Santiago lo decidió y lo escribió en su plan**, en las secciones 8 (Eve), 9 (clientes), 10 (atacante) y 11 (panel), bajo «Criterios fijados en el paso Santiago N». Las pruebas de Juan (Juan 13 a Juan 15) los comprueban; si una prueba pide otra cosa, se habla antes de cambiar el código o la prueba.
- **El contrato fue la versión 1, y con ella se alcanzó el hito 1**: Santiago hizo la sesión de contrato (Común 1) solo, con el visto bueno de Daniel y de Juan; repasó la sección 5 contra el código de `main` y confirmó los puntos que el código ya usaba: `victim` en `RelayServer` y `source` en los eventos del panel (sección 5.17), el vaciado de `seen_msg_ids` con una Eve nueva (sección 5.15) y `PreKeyStore()` sin argumentos (sección 5.3); y, de los módulos de Daniel, `frozen=True` en `IdentityKeyPair` y `WireMessage` (secciones 5.3 y 5.6), `None` por omisión en la preclave de un solo uso de `PreKeyBundle` e `InitialHeader` (secciones 5.3 y 5.4), `offset=0` en `read_u32` (sección 5.1) e `iterations` en `safety_number` (sección 5.7).
- **La versión 2 del contrato ya está en el código**: Santiago la propuso el 11 de diciembre de 2026, con el visto bueno de Daniel y de Juan, para resolver los dos límites que quedaban (preguntas 13 y 14 de la sección 10.4). Cambia la regla del cliente al recibir (sección 5.6) y el formato del estado (sección 5.15), y solo toca `client.py` y `attacker.py`: `session.py`, `mirror.py` y `mitm.py` quedan como estaban. El guion no cambia, y la preparación de la demostración ya aparta los estados viejos, que la versión 2 rechaza (sección 8.1).
- **Con el primer ensayo de red (Común 3), el 14 de diciembre de 2026, se alcanzó el hito 2**: Alice y Bob conversaron a través de Eve en los tres computadores con la sesión real, y `pytest` pasó entero en los tres. Ese mismo día, el primer ensayo completo (Común 4) corrió el guion en los tres computadores, salvo la captura de Wireshark en la red, y sus registros no se guardaron.
- **El segundo ensayo completo (Común 5) se hizo el 15 de diciembre de 2026**: el guion entero en los tres computadores, con el panel y la escena del intermediario; el atacante dio la tabla de la sección 6.9 fila por fila, Wireshark capturó en la red sin ningún texto en claro y los registros quedaron en `ensayo/`. Con él se alcanzó el hito 3, y ese mismo día se dieron por terminados los demás pasos comunes (Común 2 y Común 6 a Común 9). También ese día Santiago asumió la revisión del panel (Daniel 13 y la parte de Juan 16) y el informe completo con las diapositivas (Daniel 14 y Daniel 15, Juan 16 y Juan 17), que se dieron por terminados en sus planes. Santiago terminó la revisión del panel ese mismo día y cerró Santiago 17, y después Santiago 18, con el informe, las diapositivas y el guion del orador.

## 10. Informe y presentación

### 10.1 Esqueleto del informe

Desde el 15 de diciembre de 2026, Santiago escribe el informe completo y arma el documento final (Santiago 18); el nombre entre paréntesis dice de qué componente sale cada sección.

1. **Introducción**: el problema del cartero y los tres problemas de la propuesta.
2. **Modelo de amenaza**: Eve como servidor que lo graba todo y puede actuar, el robo del estado de un dispositivo y lo que queda fuera. Se apoya en las Definiciones 112 y 113 de las notas (modelos de ataque y objetivos de un acuerdo de clave).
3. **X3DH y números de seguridad** (Daniel): claves, cálculo de $SK$, papel de cada $DH_i$, la firma de la preclave y el ataque que evita (sección 4.5 de X3DH), la repetición sin preclave de un solo uso, la negabilidad (*deniability*) y el intermediario que solo detectan los números de seguridad.
4. **Doble trinquete** (Juan): las cadenas de derivación, el trinquete simétrico como generador con resistencia al retroceso, el de Diffie-Hellman como resiembra con entropía nueva, y los mensajes desordenados con lo que cuestan.
5. **Sobre del mensaje**: el cifrado autenticado con datos asociados, el nonce derivado y la desviación D2.
6. **Arquitectura e implementación** (Santiago): los tres computadores, las capas, el protocolo de red, las reglas de persistencia, Eve y el panel.
7. **Evaluación** (Juan): pruebas, vectores conocidos, la tabla del atacante, la comparación y la captura.
8. **Discusión**: metadatos, agotamiento de preclaves, lo que el protocolo no protege, las desviaciones D1 a D5 y los dos casos que llevaron a la versión 2 del contrato, el inicio simultáneo y el momento del robo (preguntas 13 y 14 de la sección 10.4).
9. **Conclusiones** y **referencias**.

### 10.2 Las dos propiedades, en forma de enunciado

**Secreto hacia adelante.** Si el adversario obtiene en el instante $t$ el estado completo de una parte, las claves de los mensajes cuyas claves ya se habían borrado antes de $t$ son indistinguibles del azar para él. Idea de la prueba: la cadena simétrica es $CK_{i + 1} = \mathrm{HMAC}_{CK_i}(\texttt{0x02})$ y $MK_i = \mathrm{HMAC}_{CK_i}(\texttt{0x01})$; si HMAC es una función seudoaleatoria (Definición 69 y Observación 168 de las notas), conocer $CK_{i + 1}$ no da información sobre $CK_i$ ni sobre $MK_i$, y la cuenta de saltos de la Observación 260 acota la ventaja con $j$ pasos por $2j\varepsilon$. Las claves guardadas como saltadas son la excepción, y la tabla de la sección 6.9 la muestra.

**Seguridad poscompromiso.** Si el adversario obtiene el estado de una parte y después solo escucha, las claves derivadas después del primer paso de Diffie-Hellman en que la víctima use un par generado tras el robo son indistinguibles del azar para él. Idea de la prueba: la nueva clave raíz es $\mathrm{HKDF}\left(RK, g^{xy}\right)$ con $x$ e $y$ generados después del robo, de los que el adversario solo vio $g^{x}$ y $g^{y}$; con una KDF ideal, la Proposición 156 reduce distinguirla del azar a resolver el problema computacional de Diffie-Hellman. Es la resiembra con entropía nueva que la Definición 28 llama resistencia a la predicción.

### 10.3 Presentación

Estructura sugerida, a ajustar con la duración que dé el profesor. Las diapositivas de todos los bloques las hace Santiago (Santiago 18):

| Bloque | Quién | Contenido |
|---|---|---|
| El problema | Santiago (Eve) | El cartero, los tres problemas y por qué Eve es el servidor. |
| Problema 1 | Daniel (Alice) | X3DH en un dibujo con los cuatro Diffie-Hellman; por qué Bob puede estar desconectado; la firma y los números de seguridad. |
| Problemas 2 y 3 | Juan (Bob) | Las dos cadenas, las dos propiedades y la conexión con la Definición 28; el panel 3. |
| Arquitectura | Santiago (Eve) | Los tres computadores, las capas, el protocolo, la persistencia y los mensajes desordenados. |
| Demostración | Los tres, cada uno en su computador | El guion de la sección 8.2. |
| Límites | Los tres | Metadatos, preclaves, teléfono desbloqueado. |

Como la presentación vale $60$ puntos y cada uno debe poder explicar el sistema completo, **el segundo ensayo se hace rotando las partes**: Daniel presenta los problemas 2 y 3, Juan el problema y la arquitectura, y Santiago el problema 1.

### 10.4 Preguntas probables y por dónde va la respuesta

1. **¿Por qué no firmar cada mensaje?** Reduce la negabilidad, agranda los mensajes y empeora el daño si se rompe la firma o se filtra una efímera (sección 4.5 de X3DH).
2. **¿Qué pasa si se acaban las preclaves de un solo uso?** Tres Diffie-Hellman en vez de cuatro: el primer mensaje queda expuesto si más tarde caen $IK_B$ y la $SPK$, y se puede repetir (secciones 4.2 y 4.6 de X3DH; Proposición 165 de las notas sobre lo que no cabe en dos mensajes).
3. **¿Por qué no usar directamente el secreto de Diffie-Hellman como clave?** No es uniforme (Proposición 152 de las notas) y una KDF arregla la forma, no la cantidad (Observación 265); con una KDF ideal basta el problema computacional (Proposición 156).
4. **¿Es seguro un nonce derivado con AES-GCM?** Sí, porque cada clave se usa una vez; el peligro es que el estado retroceda (Proposición 103 y regla R1).
5. **¿Qué ve Eve?** La tabla de metadatos de la sección 6.9.
6. **¿Qué no protege el protocolo?** Un teléfono desbloqueado, un adversario activo que ya tiene el estado, un generador aleatorio comprometido. Y los números de seguridad solo protegen si de verdad se comparan.
7. **¿Por qué la conversación tarda un turno en curarse?** Fila A7 de la tabla de la sección 6.9.
8. **¿Qué cuesta tolerar mensajes perdidos?** Cada clave guardada es una excepción al secreto hacia adelante (fila A5), y hace falta un tope contra remitentes maliciosos (sección 6.4).
9. **¿Por qué el adversario es el servidor?** Es quien ve pasar todo, y es el modelo de amenaza de la propuesta (sección 4.1).
10. **¿El panel hace trampa?** No: solo dibuja los registros de Eve y el estado robado; el guion está rotulado como algo que Eve no conoce (sección 6.10).
11. **¿Por qué dos claves de identidad?** Desviación D1.
12. **¿Por qué $5200$ vueltas de SHA-512?** Para encarecer la búsqueda de una identidad falsa con las mismas cifras (sección 6.6).
13. **¿Qué pasa si Alice y Bob se escriben por primera vez a la vez?** Cada uno hace X3DH por su lado y envía su primer mensaje con su `initial`. Al recibir el del otro, cada uno crea la sesión que ese mensaje trae y archiva la suya en lugar de borrarla (regla del cliente de la sección 5.6). Quedan cruzados, Alice en la sesión que empezó Bob y Bob en la de Alice, pero el mensaje siguiente lo descifra una sesión archivada del receptor, que vuelve a ser la activa; en cuanto un mensaje se contesta sin cruzarse con otro, los dos quedan en la misma sesión, y ningún mensaje se pierde. Es lo que hace Signal guardando varias sesiones por contacto (el algoritmo Sesame). La versión 1 del contrato reemplazaba la sesión y la conversación quedaba rota en los dos sentidos. El guion no lo produce, porque Bob empieza desconectado; lo prueba `test_simultaneous_start_converges`.
14. **¿Cómo sabe Eve qué mensajes son anteriores al robo?** Por el estado robado: el mayor `msg_id` entre los que la víctima ya había procesado y los que había enviado, `seen_msg_ids` y `sent_msg_ids` (sección 5.15). Con solo los recibidos, como en la versión 1 del contrato, un mensaje que la víctima envió después de su último recibido y antes del robo quedaría del lado de después: Eve daría `new_ratchet_key` en lugar de `deleted_key`, y el panel avisaría antes de tiempo que perdió el hilo. Queda una ventana: si el cliente cae entre el `ok` de Eve y el guardado que anota el `msg_id`, ese mensaje vuelve a quedar del lado de después. Solo cambia su motivo, nunca si se lee.

## 11. Qué leer y dónde está en las notas

La propuesta remite a las notas del profesor (Tema 11, Def. 11.9, etc.). Esta tabla da el lugar equivalente en `Notas\Criptografía y seguridad.tex`.

| Tema de la propuesta | En las notas del curso | Para qué sirve |
|---|---|---|
| Tema 11: Diffie-Hellman, CDH y DDH | §11.1, Definición 107; §11.2, Definiciones 109 y 110 | Base de X3DH y del trinquete de Diffie-Hellman. |
| Modelos de ataque (Def. 11.9) y metas de seguridad (Def. 11.10) | §11.3, Definiciones 112 y 113, Observación 259 y Proposición 159 | Los modelos con que se analiza Signal; la Proposición 159 dice qué forma de protocolo no tiene secreto hacia adelante. |
| Intermediario (11.12) | §11.4, Definición 114 y Proposición 161, inciso $ii$ | El ataque que la firma de la $SPK$ y los números de seguridad evitan. |
| Diffie-Hellman autenticado (11.13) | §11.4, Definición 115 y Proposición 162; su inciso $iii$ es la repetición | Las preclaves de un solo uso contra la repetición. |
| MQV (11.15) | §11.4, Definición 116 y Proposiciones 164 y 165 | X3DH autentica como MQV, mezclando claves de largo plazo y efímeras. |
| Ataque 11.16 y PRF (Def. 7.7) | §11.1, Proposición 152 y HKDF (RFC 5869); §11.2, Proposición 156; §11.5, Observación 265; §7.2, Definición 69 y Observación 166 | No usar nunca el secreto de Diffie-Hellman directo. |
| HMAC (Tema 7.3) | §7.3, Definición 70 y Observación 168 | Cada vuelta de la cadena simétrica es un HMAC. |
| AEAD y AES-GCM (Tema 8) | §8.2, Definiciones 80 y 81; §8.3, Definición 82 y Proposiciones 102 y 103 | El sobre de cada mensaje y la regla R1. |
| Resistencia al retroceso y a la predicción (Def. 2.6) | §2.4, Definición 28; §11.3, Observación 260 | La conexión clave de la propuesta: trinquete simétrico y trinquete de Diffie-Hellman. |
| Firmas (Tema 10.4) | §10.5, Definición 104 | La firma de la $SPK$ y la de vinculación. |
| Curvas elípticas (capítulo 12 del libro) | §12.3, Definición 121; §12.4, Observación 276 y el ejemplo «Los números de Curve25519» | X25519 es la misma idea que la Definición 107 sobre otra estructura. |

**Fuera de las notas**, por orden de importancia: las especificaciones de X3DH y del doble trinquete (referencia principal de la implementación), la documentación de `cryptography` para X25519, Ed25519, HKDF, HMAC y AESGCM, el término *post-compromise security* (Cohn-Gordon, Cremers y Garratt, *On Post-Compromise Security*, CSF 2016) y el código de los números de seguridad de libsignal.

## 12. Riesgos y cómo se mitigan

| Riesgo | Señal temprana | Mitigación |
|---|---|---|
| La integración llega tarde y falla toda junta | Al llegar al hito 2 no corre la prueba en un proceso | El contrato primero (Común 1), `FakeSession`, integración en un proceso antes de la red. |
| Errores de bytes: sal y material cambiados, orden de los bytes, longitudes | Las dos partes derivan claves distintas | Vectores RFC, una sola función por formato, prueba del orden de `KDF_RK`. |
| El estado retrocede y se reusa una clave con AES-GCM | Un reinicio repite $N_s$ | Regla R1 y su prueba: matar el cliente entre el envío y el guardado. |
| Una pérdida o una excepción desincroniza la sesión | Tras un mensaje perdido o alterado, los siguientes tampoco descifran | Los cinco mecanismos de la sección 6.4 y sus pruebas de entregas permutadas. |
| La red del salón no deja comunicarse a los computadores | `Test-NetConnection` falla | Hotspot propio, regla del cortafuegos, IP comprobada en el momento y montaje de un computador como respaldo. |
| El panel se come el tiempo del núcleo | Con el atacante ya hecho (Santiago 15), la demostración aún no corre de punta a punta | El panel es una vista sobre registros que ya existen: fase 1 primero, fase 2 después del congelamiento del núcleo, y el atacante de consola como respaldo. |
| La demostración en vivo falla | | Panel en modo de repetición (sección 8.4). |
| Alguien solo conoce su parte | En el primer ensayo alguien no sabe responder fuera de su bloque | Revisión cruzada de *pull requests* y ensayo rotativo. |
| Las pruebas se atrasan y frenan a los demás | Un módulo terminado se queda esperando sus pruebas | Juan escribe las pruebas de cada módulo antes que el módulo, según el orden de sus pasos; mientras tanto, quien implementa comprueba a mano con los casos de su plan. |
| El computador de Eve falla en la presentación | No arranca, no proyecta o no se conecta al hotspot | Los registros del mejor ensayo en la memoria USB, para el modo de repetición en otro computador. |

## 13. Lista de verificación de la entrega

- [ ] `python -m pytest -q` pasa entero en los tres computadores, instalados con `scripts/install.ps1`.
- [ ] Los vectores de la sección 7.1 están en `test_primitives.py` y en `test_fingerprint.py`.
- [ ] La tabla de la sección 6.9 sale igual en `test_security.py`, en la consola del atacante y en el panel.
- [ ] La demostración completa corrió en los tres computadores sobre el hotspot.
- [ ] Los registros del mejor ensayo están guardados y el panel los reproduce en modo de repetición.
- [ ] El README explica la instalación, la red (sección 4.3), el arranque de Eve, de los clientes, del atacante y del panel, y las opciones de demostración.
- [ ] El informe cubre las desviaciones D1 a D5, los mensajes desordenados con su coste y la discusión de metadatos.
- [ ] Después de la presentación, la regla `e2echat` del cortafuegos se retiró del computador de Eve.
- [ ] Hubo dos ensayos cronometrados, uno con las partes rotadas.
- [ ] No hay claves, estados ni registros reales en el repositorio: `state/`, `logs/`, `robado/` y `ensayo/` van en `.gitignore`.

## Apéndice A: glosario

| Propuesta | Especificación | Notas del curso | Código |
|---|---|---|---|
| Ana y Beto | Alice y Bob | Alice y Bob | `alice`, `bob` |
| Cartero | *Server* | Adversario que escucha (Eve) | `server.py`, `attacker.py`, `dashboard.py` |
| Sello personal | *Identity key*, $IK$ | Clave de identidad | `IdentityKeyPair` |
| Candado abierto firmado | *Signed prekey*, $SPK$ | Preclave firmada | `signed_prekey` |
| Candados de un solo uso | *One-time prekeys*, $OPK$ | Preclaves de un solo uso | `one_time_prekey` |
| Paquete de candados | *Prekey bundle* | Paquete de preclaves | `PreKeyBundle` |
| Saludo inicial | X3DH | Acuerdo de clave autenticado | `x3dh.py` |
| Secreto inicial | $SK$ | Clave de sesión | `sk` |
| Motor de trinquetes | *Double Ratchet* | Doble trinquete | `DoubleRatchet` |
| Llave de cada mensaje | *Message key*, $MK$ | Clave de mensaje | `mk` |
| Mensajes desordenados | *Out-of-order messages*, *skipped message keys* | Claves saltadas | `MKSKIPPED` |
| Sobre del mensaje | AEAD con *associated data* | Cifrado autenticado con datos asociados | `envelope.py` |
| Números de seguridad | *Safety numbers*, *fingerprints* | Huellas | `fingerprint.py` |
| *Forward secrecy* | *Forward security* (en las cadenas KDF) | Secreto hacia adelante | |
| *Post-compromise security* | *Break-in recovery* | Seguridad poscompromiso | |

## Apéndice B: fuentes

- Enunciado del proyecto 17 del profesor, *Signal y el doble trinquete*, resumido en la sección 2.2.
- Propuesta: `Proyecto_Chat_E2E_Signal.pdf` (Descargas), cuatro páginas.
- M. Marlinspike y T. Perrin, *The X3DH Key Agreement Protocol*, revisión 1, 2016-11-04. signal.org/docs/specifications/x3dh/
- T. Perrin, M. Marlinspike y R. Schmidt, *The Double Ratchet Algorithm*, revisión 4, 2025-11-04. signal.org/docs/specifications/doubleratchet/
- libsignal, `rust/protocol/src/fingerprint.rs` (algoritmo y vector de los números de seguridad). github.com/signalapp/libsignal
- RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF), RFC 4231 (vectores de HMAC-SHA-256).
- J.-P. Aumasson, *Serious Cryptography*, No Starch Press, 2018, y las notas del curso sobre él.
