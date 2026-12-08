# e2e_chat

Chat cifrado de extremo a extremo tipo Signal, en Python, con X3DH y el doble trinquete. Alice y Bob conversan a través de Eve, que es a la vez el servidor de retransmisión y el adversario: guarda todo lo que pasa por ella, roba el estado de Bob a mitad de la conversación e intenta leer con él lo pasado y lo que sigue, y lo muestra en un panel web que se proyecta en la presentación. Es el proyecto final del curso de Criptografía y seguridad. Los planes de implementación están en [`Planes/`](Planes/): el maestro fija el diseño y el contrato entre módulos, y cada integrante tiene el suyo.

## Estado

El repositorio se arma por pasos, y por ahora faltan los módulos criptográficos de Daniel; los de Juan (`envelope.py`, `ratchet.py`, `mirror.py` y `baselines.py`) ya están. El panel corre ya, porque solo usa la biblioteca estándar. Lo demás necesita, además de lo que ya está en `main`:

| Parte | Necesita |
|---|---|
| Eve, el servidor | `errors.py` (Común 1) y `encoding.py` (Daniel 3) |
| Los clientes | lo de Eve, `keys.py` (Daniel 4) y `fingerprint.py` (Daniel 6); usan la sesión falsa `fake_session.py` hasta el paso Santiago 13 |
| `--evil swap-bundle` | `session.py` (Daniel 8) y `mitm.py` (Daniel 9) |
| El atacante | lo de Eve, `primitives.py` (Daniel 3), que usan los módulos de Juan, y `session.py` (Daniel 8) |
| Las pruebas de `tests/` | los módulos de Daniel: hasta entonces `pytest` se detiene al recolectarlas e `install.ps1` termina con error después de instalar. Las escribe Juan (pasos Juan 3 a Juan 15) |

Esta sección se quita cuando todo esté en `main`.

## Instalación

En Windows, con Python 3.12, desde la raíz del repositorio:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

El script crea el entorno `.venv`, instala las dependencias de `requirements.txt` y corre las pruebas. Internet solo hace falta para esto, una vez, antes de la presentación.

En macOS y Linux, lo mismo a mano:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

Todas las órdenes de abajo se escriben desde la raíz del repositorio. En macOS y Linux, `.venv\Scripts\python` se cambia por `.venv/bin/python` y las barras invertidas de las rutas por barras normales.

## La red

Los tres portátiles se conectan al hotspot de un celular, que forma una red local propia. No hace falta internet: en la mayoría de teléfonos Android el hotspot funciona con los datos móviles apagados, y los portátiles se ven entre sí aunque Windows avise «sin internet». La red del hotspot se marca en Windows como conexión de uso medido, para que no gaste datos en actualizaciones.

Eve corre en el computador de Santiago. Allí, en una terminal de administrador (clic derecho en el botón de Inicio, *Terminal (Administrador)*), con el computador ya conectado al hotspot:

1. Se marca la red como privada. Windows marca como pública toda red nueva y en una red pública no deja entrar conexiones; esto se repite con cada red nueva del hotspot:

```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```

2. Se abre el puerto `8765`, solo en redes privadas. La regla se crea una vez y queda hasta que se retire:

```powershell
New-NetFirewallRule -DisplayName "e2echat" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
```

3. Se mira la dirección de Eve, que el teléfono asigna al conectarse (algo como `192.168.x.y`):

```powershell
Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4
```

4. Con Eve ya arrancada en `0.0.0.0` (sección siguiente), en los computadores de Alice y de Bob se prueba que llegan a ella. `ping` no sirve, porque Windows suele bloquearlo; se prueba el puerto:

```powershell
Test-NetConnection 192.168.x.y -Port 8765
```

Si no llega, se revisa en este orden: la dirección, el perfil de red, la regla del cortafuegos y, por último, el aislamiento de clientes del teléfono, que algunos hotspots activan en sus ajustes.

**Después de la presentación** se retira la regla, en la terminal de administrador:

```powershell
Remove-NetFirewallRule -DisplayName "e2echat"
```

## Cómo se arranca cada parte

### Eve, el servidor

En el computador de Eve, escuchando en todas las interfaces:

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs\server_log.jsonl
```

| Opción | Qué hace | Por omisión |
|---|---|---|
| `--host` | interfaz donde escucha; `0.0.0.0` en el montaje de tres computadores | `127.0.0.1` |
| `--port` | puerto; `0` elige uno libre | `8765` |
| `--log` | registro de lo que pasa por Eve, en JSONL | `logs/server_log.jsonl` |
| `--drop K` | pierde el mensaje `K` (`msg_id` desde $1$) después de registrarlo; se puede repetir | ninguno |
| `--shuffle` | entrega las colas en orden aleatorio | apagado |
| `--evil swap-bundle` | le da a quien la pide un paquete falso de la víctima y lee lo que le escriben | apagado |
| `--victim` | usuario que Eve suplanta con `--evil` | `bob` |

### Los clientes

En el computador de Alice (en el de Bob, igual con `bob`), con la dirección de Eve:

```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://192.168.x.y:8765
```

La opción `--state-dir` elige la carpeta del estado, que por omisión es `state`; la escena del intermediario usa `state-mitm`, para no tocar el estado de la demostración. La primera vez el cliente crea su identidad y sus preclaves y se registra con Eve. En la consola:

| Orden | Qué hace |
|---|---|
| texto sin barra | lo envía al contacto actual |
| `/chat NOMBRE` | elige contacto y crea la sesión si no la hay |
| `/safety NOMBRE` | número de seguridad con `NOMBRE`, para compararlo en persona |
| `/state` | estado del trinquete con el contacto actual |
| `/help` | la lista de órdenes |
| `/quit` | guarda y sale |

### El atacante

En el computador de Eve, con la copia robada del estado de Bob en `robado\bob.json`:

```powershell
.venv\Scripts\python -m e2echat.attacker --state robado\bob.json --log logs\server_log.jsonl --victim bob --peer alice --follow --out logs\attack_log.jsonl --comparison demo\guion.json
```

Sin `--follow`, intenta una vez cada mensaje entre la víctima y su contacto que haya en el registro de Eve, imprime la tabla y termina. Con `--follow`, además sigue el registro, intenta cada mensaje nuevo al llegar y escribe el registro del atacante, que dibuja el panel; se detiene con Ctrl+C.

| Opción | Qué hace |
|---|---|
| `--state` | copia robada del estado de la víctima |
| `--log` | registro de Eve |
| `--victim`, `--peer` | la víctima y su contacto |
| `--follow` | sigue el registro y escribe el del atacante |
| `--out` | registro del atacante, solo con `--follow`; por omisión `logs/attack_log.jsonl` |
| `--comparison` | guion de la demostración, para las columnas de la comparación; solo con `--follow` |

### El panel

En el computador de Eve, y el navegador en `http://127.0.0.1:8080` en pantalla completa (F11):

```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs --script demo\guion.json
```

Escucha solo en `127.0.0.1`: nadie más en el hotspot puede abrirlo. Dibuja los dos registros de Eve y nada de los computadores de Alice o de Bob; el guion aparece rotulado como algo que Eve no conoce.

| Opción | Qué hace | Por omisión |
|---|---|---|
| `--logs` | carpeta de los registros en vivo | `logs` |
| `--script` | guion de la demostración | `demo/guion.json` |
| `--port` | puerto en `127.0.0.1`; `0` elige uno libre | `8080` |
| `--replay` | carpeta de un ensayo guardado, que se repite en lugar de los registros en vivo | ninguna |
| `--speed` | velocidad de la repetición; `2` es el doble | `1` |

La línea de tiempo (panel 1) va siempre a la izquierda. La columna derecha muestra una vista a la vez, que se elige con los botones del pie o con la tecla de su número: `4`, el paquete de Bob y los cuatro Diffie-Hellman de X3DH; `2`, el robo con la comparación (paneles 2 y 5); `3`, las cadenas del doble trinquete. Empieza en el paquete y pasa sola al robo cuando Eve carga el estado robado. En la escena del intermediario, el panel 6 toma la columna entera y los botones se ocultan.

## La demostración

El guion completo está en la sección 8.2 del plan maestro, y las órdenes de Eve en la sección 17 del plan de Santiago.

**Quince minutos antes**: hotspot encendido y los tres conectados; en el computador de Eve, el perfil privado y la dirección (sección «La red»). Se apartan los registros del último ensayo, para empezar con registros vacíos:

```powershell
Rename-Item logs ("logs-" + (Get-Date -Format "HHmm"))
```

Eve arranca perdiendo el séptimo mensaje, A5:

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs\server_log.jsonl --drop 7
```

Alice y Bob, con estados vacíos, se conectan una vez y salen con `/quit`: quedan registrados con esta Eve, y nadie envía mensajes de prueba. Después se arranca el panel y Wireshark captura en `Wi-Fi` con el filtro `tcp port 8765`.

**El robo**: se copia `state\bob.json` del computador de Bob a una memoria USB, se deja en `robado\bob.json` del de Eve y se arranca el atacante con `--follow` (sección «El atacante»):

```powershell
Copy-Item E:\bob.json robado\bob.json
```

**El intermediario**: se cierran con Ctrl+C Eve, el atacante y el panel, y se arrancan Eve suplantando a Bob, con registros aparte, y el panel sobre ellos (después se recarga el navegador):

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-mitm\server_log.jsonl --evil swap-bundle --victim bob
```

```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs-mitm --script demo\guion.json
```

Bob se conecta con `--state-dir state-mitm`, después Alice, también con `--state-dir state-mitm`; Alice hace `/chat bob` y escribe «Hola Bob», y el panel lo muestra en claro. Los dos hacen `/safety` y leen sus cifras frente a frente: no coinciden.

Las opciones de la demostración, en resumen:

| Opción | De qué | Para qué |
|---|---|---|
| `--drop 7` | Eve | pierde A5: Bob guarda su clave como saltada y el robo la deja leer |
| `--shuffle` | Eve | entrega fuera de orden, para mostrar que el trinquete lo soporta |
| `--evil swap-bundle` | Eve | la escena del intermediario |
| `--state-dir state-mitm` | clientes | estados aparte para el intermediario |
| `--follow` | atacante | lee en vivo y alimenta el panel |
| `--comparison` | atacante | las columnas de clave fija y de trinquete simétrico del panel 5 |
| `--replay` | panel | repite un ensayo guardado, por ejemplo `--replay ensayo --speed 2` |

Los estados, los registros, la copia robada y los ensayos (`state/`, `logs/`, `robado/` y `ensayo/`) quedan fuera de Git.

## Montaje de un solo computador

Es el respaldo si la red falla en el salón, y también se ensaya. Todo corre en el computador de Eve con el mismo código: Eve en `127.0.0.1`, que es su interfaz por omisión, y los clientes de Alice y de Bob en dos ventanas más.

```powershell
.venv\Scripts\python -m e2echat.server --port 8765 --log logs\server_log.jsonl --drop 7
```

```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://127.0.0.1:8765
```

```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://127.0.0.1:8765
```

El panel y el atacante se arrancan igual que en el montaje de tres computadores; el robo es copiar `state\bob.json` a `robado\bob.json` en el mismo computador. Wireshark captura entonces en el adaptador de *loopback* de Npcap.

Si falla también esto, el panel repite los registros del mejor ensayo, guardados en `ensayo/`, y después queda el video grabado en el ensayo Común 5:

```powershell
.venv\Scripts\python -m e2echat.dashboard --replay ensayo --speed 2
```

## Pruebas

```powershell
.venv\Scripts\python -m pytest -q
```

Las pruebas de seguridad, que reproducen la tabla del atacante, con el detalle de cada una:

```powershell
.venv\Scripts\python -m pytest tests\test_security.py -v
```

Regla del grupo: no se fusiona una rama con pruebas fallando.
