# Plan de prueba con los tres computadores

Guía para probar entre los tres todo el proyecto, de punta a punta, en el montaje real: Alice en el portátil de Daniel, Bob en el de Juan y Eve en el de Santiago, los tres en el hotspot de un celular. Recorre en orden la preparación de cada computador, la red, una conversación libre por la red y el guion completo de la demostración, con el robo, el atacante, el panel, la comparación, el intermediario y Wireshark. Cada parte dice quién hace qué, en qué computador, la orden exacta y lo que se tiene que ver; al final están lo que se anota y qué hacer si algo falla.

La conversación libre es el paso Común 3 del plan maestro (primer ensayo de red) y el guion completo es el paso Común 4 (primer ensayo completo). El guion es el de la sección 8.2 del maestro, la red la de su sección 4.3 y la tabla del atacante la de su sección 6.9; el README tiene las mismas órdenes.

## Índice

1. Quién es quién
2. Antes de juntarse
3. La red
4. Calentamiento: conversación libre por la red (Común 3)
5. El guion completo (Común 4)
6. Al terminar
7. Qué anotar
8. Si algo falla

## 1. Quién es quién

| Computador | Personaje | Lo maneja | Carpeta del repositorio | Qué corre |
|---|---|---|---|---|
| 1 | Alice | Daniel | `C:\e2e_chat` | Su cliente de consola |
| 2 | Bob, la víctima | Juan | `C:\e2e_chat` | Su cliente de consola; su `state\bob.json` es lo que Eve roba |
| 3 | Eve | Santiago | `C:\Users\surib\Proyectos\e2e_chat` | El servidor, el atacante, el panel y Wireshark |

**Santiago dirige**: dice en voz alta quién escribe y cuál es el siguiente mensaje. En el guion (Parte 5) el orden importa, porque Eve pierde el séptimo mensaje que recibe y ese tiene que ser A5.

**Convenciones**:

- Todas las órdenes se escriben en PowerShell, desde la carpeta del repositorio de ese computador (tabla de arriba). Cada terminal nueva empieza con `cd` a esa carpeta.
- `192.168.x.y` se cambia siempre por la dirección de Eve que Santiago anota en la Parte 3.
- Eve, el panel, el atacante y los clientes ocupan su terminal mientras corren. Las órdenes sueltas van en otra terminal; en Windows Terminal, una pestaña nueva se abre con Ctrl+Mayús+T.

**Las terminales**:

| Computador | Terminal | Para qué |
|---|---|---|
| Eve | Administrador | La red y el cortafuegos (Parte 3). Se abre con clic derecho en el botón de Inicio, *Terminal (Administrador)* |
| Eve | T1 | Eve, el servidor |
| Eve | T2 | El panel |
| Eve | T3 | El atacante |
| Eve | T4 | Órdenes sueltas: apartar carpetas, copiar el estado robado, guardar el ensayo |
| Alice | T1 | El cliente |
| Bob | T1 | El cliente |
| Bob | T2 | La copia del robo |

**Materiales**: los tres portátiles con su cargador; un celular con hotspot (en Android suele funcionar con los datos móviles apagados, en iPhone suele exigirlos); una memoria USB para el robo; y, en los computadores de Alice y de Bob, el guion abierto en una ventana aparte, para copiar los textos exactos (también están en la Parte 5):

```powershell
notepad demo\guion.json
```

**Si el portátil de Daniel o el de Juan es macOS o Linux**, las órdenes cambian así; la instalación a mano está en el README, sección «Instalación»:

| En Windows | En macOS o Linux |
|---|---|
| `.venv\Scripts\python` | `.venv/bin/python` |
| Rutas con `\`, como `demo\guion.json` | Rutas con `/`, como `demo/guion.json` |
| `Test-NetConnection 192.168.x.y -Port 8765` | `nc -vz 192.168.x.y 8765` |
| Apartar los estados (Parte 4.1) | `for f in state state-mitm state-red; do [ -d "$f" ] && mv "$f" "$f-$(date +%H%M)"; done` |
| `notepad demo\guion.json` | Abrir `demo/guion.json` con cualquier editor |
| `Copy-Item state\bob.json E:\bob.json` (Parte 5.2, paso 4) | Copiar `state/bob.json` a la memoria USB con el explorador de archivos |

## 2. Antes de juntarse

Cada uno en su computador, con internet. Internet solo hace falta aquí, y solo si hay que instalar.

**Daniel y Juan**:

1. Traer lo último de `main`:

```powershell
cd C:\e2e_chat
```

```powershell
git switch main
```

```powershell
git pull
```

```powershell
git status
```

Tiene que decir que la rama está al día con `origin/main` y que no hay cambios. Si muestra cambios propios, avisen antes de seguir: no se borra nada sin revisarlo.

2. El último commit, que tiene que ser el mismo en los tres computadores:

```powershell
git log -1 --oneline
```

3. El Python del entorno:

```powershell
.venv\Scripts\python --version
```

Tiene que decir `Python 3.12.x`. Si `.venv` no existe o la orden falla, se instala; el script crea el entorno, instala las dependencias y corre las pruebas:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

4. Las pruebas:

```powershell
.venv\Scripts\python -m pytest -q
```

Tiene que terminar en `638 passed`; en el computador de Santiago tarda unos $35$ s. Si fallan casi todas, falta instalar (punto 3). Si falla alguna suelta, se anota su nombre y la última línea del error, y se sigue.

**Santiago**, en el computador de Eve:

1. Los mismos `git status`, `git log -1 --oneline` y `pytest`, desde `C:\Users\surib\Proyectos\e2e_chat`.
2. Que los puertos `8765` (Eve) y `8080` (el panel) estén libres. Si la orden no escribe nada, lo están:

```powershell
Get-NetTCPConnection -State Listen -LocalPort 8765, 8080 -ErrorAction SilentlyContinue
```

3. Que Wireshark abra y liste la interfaz `Wi-Fi`.

## 3. La red

En el sitio, con los tres juntos.

**1. El hotspot.** Se enciende y los tres portátiles se conectan. En los tres, la red del hotspot se marca como conexión de uso medido (*Configuración*, *Red e Internet*, *Wi-Fi*, las propiedades de la red, *Conexión de uso medido*), para que Windows no gaste los datos en actualizaciones. Que Windows avise «Sin internet» no importa: los portátiles se ven entre sí igual.

**2. El perfil privado**, en el computador de Eve, en la terminal de administrador. Windows marca como pública toda red nueva, y en una red pública no deja entrar conexiones:

```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```

Se comprueba con:

```powershell
Get-NetConnectionProfile -InterfaceAlias "Wi-Fi"
```

`Name` tiene que ser la red del hotspot, y `NetworkCategory`, `Private`.

**3. El puerto `8765`**, en la misma terminal. Primero se mira si la regla ya existe (al 14 de diciembre de 2026 no existe en ese computador):

```powershell
Get-NetFirewallRule -DisplayName "e2echat"
```

Si responde «No se encontraron objetos MSFT_NetFirewallRule...», se crea. Queda creada hasta que se retire (Parte 6):

```powershell
New-NetFirewallRule -DisplayName "e2echat" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
```

**4. La dirección de Eve**, que el teléfono asigna al conectarse y puede cambiar cada vez:

```powershell
(Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4).IPAddress
```

Santiago la anota y se la dice a Daniel y a Juan. Si su computador se desconecta del hotspot, se vuelve a mirar.

La prueba de que Alice y Bob llegan a Eve necesita a Eve corriendo, y por eso va en la Parte 4.

## 4. Calentamiento: conversación libre por la red (Común 3)

Antes del guion, Alice y Bob conversan libremente a través de Eve. Así se comprueban la red, la criptografía real, los números de seguridad, los reinicios y la captura de Wireshark sin gastar el guion, que no admite mensajes de prueba. El calentamiento usa carpetas propias, `logs-red` en Eve y `state-red` en los clientes, para no tocar las del guion. Todas estas carpetas quedan fuera de Git.

**4.1 Carpetas limpias.** Lo que quede de ensayos anteriores se aparta con la hora en el nombre; no se borra nada. Hace falta también porque los estados de la versión 1 del contrato ya no se cargan.

En el computador de Eve (T4):

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "logs", "logs-mitm", "logs-red") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

En los de Alice y de Bob:

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "state", "state-mitm", "state-red") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

**4.2 Eve** (T1), escuchando en todas las interfaces, sin perder mensajes y con su registro aparte:

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-red\server_log.jsonl
```

Tiene que escribir `Eve escucha en ws://0.0.0.0:8765`, `Registro: logs-red\server_log.jsonl` y `Ctrl+C para detenerla.` Si Windows muestra el aviso del cortafuegos para Python, se marca *Redes privadas* y se pulsa *Permitir acceso*, que pide la contraseña de administrador. No se pulsa *Cancelar*: Windows puede crear entonces una regla que bloquea a Python, y un bloqueo gana sobre la regla `e2echat` (Parte 8).

**4.3 Wireshark**, antes de que se conecte ningún cliente: interfaz `Wi-Fi`, filtro de captura `tcp port 8765`, y a capturar. Si la captura empieza con la conexión ya abierta, Wireshark no ve el saludo del WebSocket y no puede mostrar su contenido.

**4.4 Alice y Bob prueban que llegan a Eve.** `ping` no sirve, porque Windows suele bloquearlo; se prueba el puerto:

```powershell
Test-NetConnection 192.168.x.y -Port 8765
```

Tiene que decir `TcpTestSucceeded : True`. Si dice `False`, se va a la Parte 8 antes de seguir.

**4.5 Bob se registra y sale** (T1):

```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://192.168.x.y:8765 --state-dir state-red
```

Tiene que escribir `Conectado a Eve como bob. /help da la lista de órdenes.` Después Bob escribe `/quit`, y el cliente responde `Estado guardado.` y sale.

**4.6 Alice escribe con Bob desconectado** (T1):

```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://192.168.x.y:8765 --state-dir state-red
```

Escribe `/chat bob`, que responde `Hablas con bob.`, y después dos o tres mensajes cualesquiera. Eve los guarda en la cola de Bob.

**4.7 Bob vuelve**, con la misma orden de 4.5. Al conectarse le aparecen los mensajes de Alice, cada uno como `alice: ...`. Escribe `/chat alice` y responde; a Alice le llega `bob: ...`. Conversan unos turnos en los dos sentidos.

**4.8 Las órdenes de la consola**, en los dos:

- `/state`: una línea con el estado del trinquete (`Ns`, `Nr`, `PN`, `skipped`, `dh_steps` y el comienzo de `DHs`, `DHr`, `RK`, `CKs` y `CKr`).
- `/safety bob` en Alice y `/safety alice` en Bob: cada uno ve `Número de seguridad con ...:` y debajo $12$ grupos de $5$ cifras. Los leen en voz alta: **tienen que coincidir**.

**4.9 Reinicio de los clientes.** Los dos salen con `/quit`, vuelven a entrar con su misma orden, eligen contacto con `/chat` y se escriben un mensaje cada uno. Tiene que llegar sin ningún aviso: la sesión sale del archivo de estado.

**4.10 Reinicio de Eve.** Santiago detiene a Eve con Ctrl+C en T1 (escribe `Eve se detiene.`) y la vuelve a arrancar con la misma orden de 4.2. Los clientes no se reconectan solos: si alguno envía un mensaje, el cliente responde `Se perdió la conexión con Eve. Sal con /quit y vuelve a entrar.` Los dos salen, vuelven a entrar, eligen contacto y se escriben: tiene que funcionar igual que antes. La Eve nueva no conoce a nadie, y cada cliente se vuelve a registrar solo, sin que se note. Lo que estuviera en la cola cuando Eve se detuvo se pierde, y es lo esperado.

**4.11 Wireshark.** Con el filtro de visualización `websocket` se ven las tramas entre las direcciones de Alice y de Bob y la de Eve. Al elegir una trama y abrir *Line-based text data* en el detalle se ve su JSON: en los `send` y los `deliver`, el `header` y el `ciphertext` en base64. Ningún texto de los mensajes aparece en claro (comprobado en el computador de Eve, en *loopback*, con Wireshark 5.0: descomprime las tramas y muestra el JSON). Se detiene la captura; no hace falta guardarla.

**4.12 Fin del calentamiento.** Alice y Bob salen con `/quit`, y Santiago detiene a Eve con Ctrl+C.

## 5. El guion completo (Común 4)

El guion de la presentación, entero y en vivo: la conversación con Bob desconectado al principio, la pérdida de A5, el robo del estado de Bob, el atacante leyendo el pasado y el presente, la curación, la comparación y el intermediario.

### 5.1 Preparación

1. **Eve** (T4). Se apartan los registros del guion, por si quedaron de otra vuelta, y se crea la carpeta de la copia robada, sin la cual falla el `Copy-Item` del robo. En la primera vuelta el primer bloque no hace nada; sirve si hay que repetir el guion:

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "logs", "logs-mitm") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

```powershell
New-Item -ItemType Directory -Force robado
```

2. **Alice y Bob** apartan sus estados del guion. Si quedara un `state-mitm` viejo, Alice ya tendría sesión con Bob en la escena del intermediario, no pediría su paquete y Eve no podría suplantarlo:

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "state", "state-mitm") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

3. **Eve** (T1), perdiendo el séptimo mensaje:

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs\server_log.jsonl --drop 7
```

Además de las líneas de 4.2, tiene que escribir `Pierde los mensajes: 7`.

4. **Bob y después Alice se registran y salen**, cada uno en su T1, sin `--state-dir`:

```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://192.168.x.y:8765
```

```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://192.168.x.y:8765
```

Cada uno espera `Conectado a Eve como ...` y sale con `/quit`. **Nadie usa `/chat` ni envía mensajes de prueba**: el séptimo mensaje que Eve recibe tiene que ser A5.

5. **El panel** (T2):

```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs --script demo\guion.json
```

Tiene que escribir `Panel en http://127.0.0.1:8080` y `Registros: logs`. Se abre el navegador en `http://127.0.0.1:8080`, en pantalla completa con F11.

6. **Wireshark**: una captura nueva en `Wi-Fi` con el filtro `tcp port 8765`, antes de que nadie se conecte.

7. **Bob** abre su T2 en `C:\e2e_chat`, para la copia del robo.

### 5.2 Los pasos del guion

**La regla**: nadie escribe nada fuera del guion ni antes de su turno. Cada uno envía su siguiente mensaje solo cuando vio llegar el último del otro, y Santiago da la señal. Las órdenes de la consola (`/chat`, `/state`, `/safety`) no son mensajes y no cuentan.

Los textos, tal como están en `demo\guion.json`; se copian y se pegan en la consola (clic derecho o Ctrl+V):

| Etiqueta | Lo envía | Texto |
|---|---|---|
| A1 | Alice | Hola Bob, te escribo aunque estés desconectado. |
| A2 | Alice | Cuando te conectes, avísame. |
| A3 | Alice | Tengo noticias del proyecto. |
| B1 | Bob | Hola Alice, ya me conecté. |
| B2 | Bob | ¿Qué noticias? |
| A4 | Alice | La clave del casillero es 4721. |
| A5 | Alice | Y la reunión es el jueves a las 3. |
| A6 | Alice | ¿Te llegó todo? |
| B3 | Bob | Me llegó la clave, pero me falta un mensaje. |
| B4 | Bob | ¿Me lo repites? |
| A7 | Alice | La reunión es el jueves a las 3. |
| B5 | Bob | Perfecto, allá nos vemos. |
| A8 | Alice | No se lo cuentes a nadie. |
| B6 | Bob | Descuida, ya nadie más puede leer esto. |

Los números de los pasos son los de la sección 8.2 del maestro.

**Paso 1. Bob está desconectado y Alice escribe.**

- Alice (T1) se conecta con la orden de 5.1, punto 4; escribe `/chat bob` (responde `Hablas con bob.`) y envía A1, A2 y A3.
- Se tiene que ver: en el panel, tres tarjetas de Alice a Bob «en cola», con el texto cifrado en base64 y sus metadatos; en Wireshark, tramas desde la dirección de Alice.

**Paso 2. Bob se conecta y responde.**

- Bob (T1) se conecta con la orden de 5.1, punto 4. Le llegan A1, A2 y A3, cada uno como `alice: ...`.
- Bob escribe `/chat alice` y envía B1; cuando Alice lo recibe, Bob envía B2.
- Se tiene que ver: a Alice le llegan `bob: Hola Alice, ya me conecté.` y `bob: ¿Qué noticias?`; en el panel, las tarjetas de A1 a A3 pasan a «entregado» y la clave de trinquete cambia de color con el cambio de turno.

**Paso 3. Alice envía A4, A5 y A6**, después de recibir B2.

- Se tiene que ver: a Bob le llegan A4 y A6, no A5, y además `Aviso: falta 1 mensaje de alice; su clave queda guardada.`; en el panel, A5 marcado como «perdido».

**Paso 4. El robo.** Nadie escribe. Juan deja abierto el cliente de Bob y se aleja.

- Santiago conecta la memoria USB al computador de Bob y, en la T2 de Bob, copia el estado. `E:` es un ejemplo: la letra que Windows le dé a la memoria se ve en el Explorador, en *Este equipo*:

```powershell
Copy-Item state\bob.json E:\bob.json
```

- Vuelve al computador de Eve con la memoria y, en T4, deja la copia en `robado`. La letra de la memoria puede ser otra en este computador:

```powershell
Copy-Item E:\bob.json robado\bob.json
```

- En T3, el atacante:

```powershell
.venv\Scripts\python -m e2echat.attacker --state robado\bob.json --log logs\server_log.jsonl --victim bob --peer alice --follow --out logs\attack_log.jsonl --comparison demo\guion.json
```

- Se tiene que ver: en T3, `Registro de Eve: logs\server_log.jsonl`, `Registro del atacante: logs\attack_log.jsonl`, `Comparación con el guion demo\guion.json.` y `Ctrl+C para detenerlo.`; después, **`Estado robado de bob: había procesado hasta el mensaje 8.`**, el encabezado de la tabla y sus primeras ocho filas. El panel pasa solo a la vista «2. Robo». Si dice otro número que $8$, la copia se tomó en otro momento (Parte 8).

**Paso 5. El pasado.** Sin escribir nada: en T3 y en el panel, los mensajes $1$ a $6$ y el $8$ salen ilegibles, «su clave se borró antes del robo», y el $7$, que es A5, sale legible, «clave saltada que Bob tenía guardada», con su texto.

**Paso 6. Eve lee en directo.** Santiago da la señal a Juan.

- Bob envía B3 y B4; Alice los recibe y envía A7; Bob recibe A7.
- Se tiene que ver: en T3, B3 y B4 legibles por la «cadena de envío robada» y A7 legible por «Diffie-Hellman con la clave de trinquete robada», con sus textos.

**Paso 7. La curación.**

- Bob envía B5; Alice lo recibe y envía A8; Bob lo recibe y envía B6; Alice recibe B6.
- Se tiene que ver: en T3, B5, A8 y B6 ilegibles, «par de trinquete generado después del robo»; en el panel, con B5, el aviso «Eve perdió el hilo: clave de trinquete nueva».

**Paso 8. La comparación.** En el panel, con las teclas o los botones del pie: `2` muestra el robo con la comparación (paneles 2 y 5), `3` las cadenas del doble trinquete y `4` el paquete de Bob con los cuatro Diffie-Hellman de X3DH. El panel 5 tiene que coincidir con esta tabla (sección 6.9 del maestro):

| Mensajes | Clave fija | Solo trinquete simétrico | Doble trinquete |
|---|---|---|---|
| A1 a A4, A6, B1 y B2 | Legibles | Ilegibles | Ilegibles |
| A5 | Legible | Legible | Legible |
| B3, B4 y A7 | Legibles | Legibles | Legibles |
| B5, A8 y B6 | Legibles | Legibles | **Ilegibles** |

Y la tabla del atacante en T3 tiene que quedar así (salida real del ensayo en un computador, con los textos leídos al final de cada fila legible):

| `#` | Mensaje | De | Resultado | Motivo |
|---|---|---|---|---|
| 1 | A1 | alice | Ilegible | su clave se borró antes del robo |
| 2 | A2 | alice | Ilegible | su clave se borró antes del robo |
| 3 | A3 | alice | Ilegible | su clave se borró antes del robo |
| 4 | B1 | bob | Ilegible | su clave se borró antes del robo |
| 5 | B2 | bob | Ilegible | su clave se borró antes del robo |
| 6 | A4 | alice | Ilegible | su clave se borró antes del robo |
| 7 | A5 | alice | Legible | clave saltada que Bob tenía guardada |
| 8 | A6 | alice | Ilegible | su clave se borró antes del robo |
| 9 | B3 | bob | Legible | cadena de envío robada |
| 10 | B4 | bob | Legible | cadena de envío robada |
| 11 | A7 | alice | Legible | Diffie-Hellman con la clave de trinquete robada |
| 12 | B5 | bob | Ilegible | par de trinquete generado después del robo |
| 13 | A8 | alice | Ilegible | par de trinquete generado después del robo |
| 14 | B6 | bob | Ilegible | par de trinquete generado después del robo |

**Cierre de la parte honesta.** Alice escribe `/safety bob` y Bob `/safety alice`, y leen sus cifras: **tienen que coincidir**, porque aquí Eve no se metió en medio. Después los dos salen con `/quit`, y Santiago detiene con Ctrl+C el atacante (T3), Eve (T1) y el panel (T2), y guarda el ensayo en T4. Si ya hubiera una carpeta `ensayo` de otro día, no se toca, y después se decide cuál de los dos es el mejor:

```powershell
if (Test-Path ensayo) { "ensayo ya existe: no se copia" } else { Copy-Item logs ensayo -Recurse }
```

**Paso 9. El intermediario.**

- Eve (T1), suplantando a Bob, con registros aparte:

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-mitm\server_log.jsonl --evil swap-bundle --victim bob
```

Tiene que escribir, entre sus líneas, `Suplanta a bob (swap-bundle).`

- El panel (T2), sobre esos registros; después se recarga el navegador con F5:

```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs-mitm --script demo\guion.json
```

- Bob (T1) se conecta primero, con estado aparte:

```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://192.168.x.y:8765 --state-dir state-mitm
```

- Después Alice (T1), también con estado aparte; escribe `/chat bob` y envía `Hola Bob`:

```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://192.168.x.y:8765 --state-dir state-mitm
```

- Se tiene que ver: en el panel, el panel 6 toma la columna derecha con el aviso «Eve en medio: le entregó a Alice un paquete falso de Bob.» y «Hola Bob» en claro. **A Bob no le llega nada**, y es lo correcto: Eve leyó el mensaje y no lo entregó.
- Alice escribe `/safety bob` y Bob `/safety alice`, y leen sus cifras frente a frente: **no tienen que coincidir**. Es lo que delata al intermediario.
- Los dos salen con `/quit`, y Santiago detiene con Ctrl+C a Eve (T1) y el panel (T2).

### 5.3 Wireshark

Se detiene la captura y se mira, con el filtro de visualización `websocket`: las direcciones IP de Alice y de Bob; en una trama `send`, abriendo *Line-based text data*, el `header` y el `ciphertext` en base64 y el tamaño; y que ningún texto del guion aparece en claro, tampoco «Hola Bob». Se guarda con *Archivo*, *Guardar como*, en `ensayo\captura.pcapng`, que queda fuera de Git. La captura que vaya al informe se copia a `docs\capturas\` solo cuando decidan subirla.

### 5.4 La repetición

Se comprueba que el ensayo guardado se repite, que es el respaldo si la red falla en la presentación. En T2:

```powershell
.venv\Scripts\python -m e2echat.dashboard --replay ensayo --speed 4
```

Se recarga el navegador con F5: el ensayo pasa entero, en orden, a cuatro veces la velocidad, y termina igual que en vivo. Después, Ctrl+C.

## 6. Al terminar

- Todo cerrado: los clientes con `/quit` y Eve, el panel y el atacante con Ctrl+C.
- En los tres computadores, que nada de la prueba quede para entrar en Git. Las carpetas de estado, de registros, `robado` y `ensayo` están en `.gitignore`, así que esta orden no tiene que listar ninguna de ellas:

```powershell
git status --short
```

- **La regla del cortafuegos** puede quedarse hasta la presentación: solo abre el puerto `8765` en redes privadas, y el maestro la retira después de presentar (paso Común 9). Si Santiago prefiere quitarla hoy, en la terminal de administrador, y se vuelve a crear con la Parte 3 la próxima vez:

```powershell
Remove-NetFirewallRule -DisplayName "e2echat"
```

- No se borra nada: todas las carpetas de la prueba se quedan donde están, y la próxima vez las apartan las órdenes de 4.1 y 5.1.

## 7. Qué anotar

Con estas notas se anotan en el maestro los pasos Común 3 y Común 4, lo que falta del hito 2 y lo que le falta a Santiago 16, Wireshark en la red (secciones 9.1, 9.2 y 9.6).

| Comprobación | Dónde | Resultado |
|---|---|---|
| `pytest` en el computador de Alice: `638 passed` | Parte 2 | |
| `pytest` en el computador de Bob: `638 passed` | Parte 2 | |
| `pytest` en el computador de Eve: `638 passed` | Parte 2 | |
| `TcpTestSucceeded : True` desde Alice y desde Bob | 4.4 | |
| Mensajes con Bob desconectado, entregados al conectarse | 4.6 y 4.7 | |
| Números de seguridad iguales | 4.8 | |
| Reinicio de los clientes y de Eve sin perder la sesión | 4.9 y 4.10 | |
| Wireshark muestra el JSON y ningún texto en claro | 4.11 y 5.3 | |
| Aviso de Bob al recibir A6 y A5 «perdido» en el panel | 5.2, paso 3 | |
| `había procesado hasta el mensaje 8` | 5.2, paso 4 | |
| Legibles solo A5, B3, B4 y A7, con los motivos de la tabla | 5.2, pasos 5 a 8 | |
| Aviso «Eve perdió el hilo» con B5 | 5.2, paso 7 | |
| Panel 5 igual a la tabla 6.9; vistas 3 y 4 sin errores | 5.2, paso 8 | |
| Números de seguridad iguales al final de la parte honesta | 5.2, cierre | |
| «Hola Bob» en claro en el panel 6, nada a Bob y números distintos | 5.2, paso 9 | |
| La repetición pasa entera | 5.4 | |
| Duración del guion, de A1 al final del paso 9 | Parte 5 | |
| Lo que falló, con el mensaje exacto | Todas | |

## 8. Si algo falla

| Qué se ve | Causa probable | Qué hacer |
|---|---|---|
| `TcpTestSucceeded : False`, o el cliente dice `No se pudo conectar con Eve en ws://...` | La red o el cortafuegos de Eve | En este orden: que Eve esté corriendo con `--host 0.0.0.0` (su terminal dice `ws://0.0.0.0:8765`); la dirección (Parte 3, punto 4) y que la orden lleve `ws://` y `:8765`; el perfil privado (punto 2); la regla `e2echat` (punto 3); un bloqueo de Python en el cortafuegos (debajo de la tabla); y, por último, el aislamiento de clientes del teléfono, que algunos hotspots activan en sus ajustes (se desactiva, o se usa otro celular) |
| Se canceló el aviso del cortafuegos para Python | Una regla de bloqueo para Python, que gana sobre `e2echat` | Las dos órdenes de debajo de la tabla |
| El cliente termina con un error que dice `is not a version 2 state` | Un estado viejo, de la versión 1 del contrato o de otro usuario | Apartar las carpetas de estado (4.1 o 5.1, punto 2) y volver a entrar |
| `Se perdió la conexión con Eve. Sal con /quit y vuelve a entrar.` | Eve se detuvo, o el portátil salió del hotspot | Lo que dice el mensaje, con Eve otra vez corriendo |
| `Elige primero un contacto con /chat NOMBRE.` | Se escribió texto sin contacto elegido | `/chat bob` o `/chat alice`, y volver a enviar |
| `Hablas con bob, pero Eve respondió: ...` | Bob no se registró con esta Eve | Bob se conecta una vez y sale (5.1, punto 4); el mensaje de Alice no se envió |
| Bob avisa la falta en otro mensaje que A6, o el panel marca «perdido» otro que A5 | Se envió un mensaje de más o fuera de turno | El guion ya no sale como debe: se cierra todo y se repite desde 5.1 |
| `había procesado hasta el mensaje` con otro número que $8$ | La copia se tomó antes de que Bob recibiera A6 o después de que enviara B3 | Igual que la fila anterior: se repite desde 5.1 |
| El atacante dice `El mensaje N aparece después del M: Eve se reinició sobre el mismo registro.` | Eve se reinició con el mismo `logs` | Se repite desde 5.1, que aparta `logs` |
| El atacante dice `No existe el registro de Eve ...` o `No existe el guion ...` | La terminal no está en la carpeta del repositorio | `cd C:\Users\surib\Proyectos\e2e_chat` y la misma orden |
| `Copy-Item` falla al copiar a `robado` | Falta la carpeta, o la letra de la memoria es otra | `New-Item -ItemType Directory -Force robado` (5.1, punto 1); la letra, en el Explorador |
| El panel dice `No se pudo abrir el puerto 8080` | Otro panel sigue abierto | Ctrl+C en la terminal del otro panel, y la misma orden |
| El navegador no muestra los eventos nuevos | La página es de antes de arrancar el panel | F5 |
| En el paso 9, el panel 6 no muestra «Hola Bob» | Alice ya tenía sesión con Bob en `state-mitm`, y no pidió el paquete | Se cierra la escena, se apartan `state-mitm` en los dos (5.1, punto 2) y `logs-mitm` en Eve, y se repite el paso 9 |

**Un bloqueo de Python en el cortafuegos** se busca así, en el computador de Eve; si la orden no lista nada, no lo hay:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Where-Object DisplayName -like "*python*"
```

Si lista alguna regla, se quita en la terminal de administrador; la orden solo toca reglas de bloqueo:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Where-Object DisplayName -like "*python*" | Remove-NetFirewallRule
```

**Si la red no se arregla**, la prueba sigue en el computador de Eve con el montaje de un solo computador, que está en el README, sección «Montaje de un solo computador»: Eve en `127.0.0.1` y los clientes de Alice y de Bob en dos ventanas más.
