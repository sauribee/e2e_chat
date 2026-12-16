# Plan de implementación - Santiago

Plan personal de Santiago para el chat cifrado de extremo a extremo tipo Signal. Le corresponde **todo lo que no es criptografía del núcleo**: Eve como servidor y como atacante, los clientes de consola de Alice y Bob, el panel web de Eve, el repositorio y su instalación, la red, la captura en Wireshark, el respaldo y la conducción de la demostración. En la demostración es **Eve**, en **este computador**, el que se proyecta.

Este plan desarrolla, para Santiago, el [Plan de implementación - Maestro](<Plan de implementación - Maestro.md>). El maestro fija el diseño y, sobre todo, el **contrato entre módulos** (su sección 5): los nombres, los argumentos y los formatos que aquí se usan salen de allí. Si este plan y el contrato no coinciden, manda el contrato, y la diferencia se corrige en los dos. Los planes de los otros dos son [Plan de implementación - Daniel](<Plan de implementación - Daniel.md>) y [Plan de implementación - Juan](<Plan de implementación - Juan.md>).

Escrito el 5 de diciembre de 2026, con el estado de este computador comprobado ese día y pasos numerados en lugar de un calendario, y adaptado el 6 de diciembre al repositorio `e2e_chat`.

## Índice

1. Tu papel en el equipo
2. Este computador como Eve
3. El repositorio y su esqueleto
4. Tus archivos y en qué paso los entregas
5. Lo que recibes de los demás
6. `protocol.py`
7. `fake_session.py`
8. `server.py`
9. `client.py`
10. `attacker.py`
11. `dashboard.py` y la página del panel
12. La red
13. Wireshark
14. Respaldo: video y montaje de un computador
15. README
16. Tus pasos en orden
17. La demostración desde Eve
18. Informe y presentación
19. Preguntas que te pueden hacer
20. Lista de verificación

## 1. Tu papel en el equipo

**Lo que construyes.**

| Capa | Archivo | Para qué sirve |
|---|---|---|
| Red | `protocol.py` | Los mensajes JSON del protocolo y los registros de eventos. |
| Eve, servidor | `server.py` | Guarda paquetes y colas, entrega, pierde o desordena a voluntad, registra todo y, en la escena del intermediario, suplanta a Bob. |
| Aplicación | `client.py` | El cliente de consola de Alice y de Bob, con su archivo de estado y las reglas R1 a R3. |
| Pruebas tempranas | `fake_session.py` | Una sesión sin criptografía para probar la red desde el principio, sin esperar la sesión de Daniel. |
| Eve, atacante | `attacker.py` | Lee el registro, carga el estado robado, le pasa cada mensaje al espejo de Juan y escribe lo que consigue leer. |
| Panel | `dashboard.py`, `dashboard/` | La interfaz web de Eve, la pantalla que se proyecta. |
| Montaje | `requirements.txt`, `pyproject.toml`, `.gitignore`, `scripts/install.ps1`, `README.md` | Que los tres computadores queden listos con una orden. |

Además: la red del hotspot y el cortafuegos, Wireshark, el video de respaldo, el montaje de un computador y la conducción de la demostración.

**Lo que no haces.** La criptografía: las primitivas, el llavero, X3DH, la sesión, los números de seguridad y las claves falsas son de Daniel; el sobre, el trinquete, el espejo y la comparación, de Juan. **Las pruebas oficiales, también las de tus módulos, las escribe Juan** (pasos Juan 13 a Juan 15); mientras tanto compruebas a mano con los casos de cada sección.

**Revisión cruzada.** Juan revisa tus *pull requests* de Eve, los clientes y el atacante; Daniel, los del panel, hasta el 15 de diciembre de 2026, cuando asumiste tú la revisión del panel (Santiago 17). Tú revisas los de Daniel: el llavero, X3DH, la sesión, los números de seguridad y el intermediario.

## 2. Este computador como Eve

Su estado, comprobado el 5 de diciembre de 2026 (es la tabla de la sección 4.5 del maestro, con las órdenes):

| Aspecto | Estado | Qué hacer |
|---|---|---|
| Sistema | Windows 11 Home Single Language | Nada. |
| Python | 3.12.10 en `%LOCALAPPDATA%\Programs\Python\Python312`; sin lanzador `py`; hay además un Python 3.13 de Microsoft Store, donde está `ruff` | Crear el entorno con `python` (el 3.12) y usar siempre `.venv\Scripts\python`. |
| Bibliotecas globales | `cryptography` 50.0.2; ni `websockets` ni `pytest` ni `pytest-asyncio` | Nada global: todo va dentro de `.venv` con `install.ps1`. |
| Git y GitHub CLI | Git 2.53.0 y `gh` instalados | Comprobar la sesión de `gh` en el paso Santiago 1. |
| VS Code | Instalado | Abrir `C:\Users\surib\Proyectos\e2e_chat` como carpeta. |
| Wireshark y Npcap | Wireshark 5.0.0 y Npcap 1.89, instalados en el paso Santiago 1 (sección 13) | Nada. |
| Red | Adaptador `Wi-Fi` (Realtek 8822CE) activo; `Ethernet` desconectado; la red actual, **pública** | Marcar como privada la red del hotspot (sección 12). |
| Cortafuegos | Activo en los perfiles de dominio, privado y público | Regla del puerto `8765` (sección 12). |
| Puertos `8765` y `8080` | Libres | Nada. |
| Permisos | La sesión normal no es de administrador | Terminal de administrador para las dos órdenes de red; Wireshark captura sin ella. |
| PowerShell | `RemoteSigned` para el usuario | `install.ps1` corre con `-ExecutionPolicy Bypass` sin cambiar nada. |
| Disco | $70.4$ GB libres en `C:` y $907$ GB en `D:` | El repositorio está en `C:\Users\surib\Proyectos\e2e_chat`. |

**El repositorio**: `e2e_chat`, público en GitHub (`https://github.com/sauribee/e2e_chat`), en `C:\Users\surib\Proyectos\e2e_chat`, una ruta sin espacios ni tildes (las rutas con tildes dan problemas en algunas herramientas). Dentro, el paquete de Python se llama `e2echat` y los cuatro planes están en `planes/`. Los registros, el estado robado y los ensayos viven allí mismo, fuera de Git (`logs/`, `robado/`, `ensayo/`); como el repositorio es público, que no entren en Git es una regla de seguridad.

**Comprobaciones del paso Santiago 1**, en una terminal normal:

```powershell
python --version
```

Tiene que decir `Python 3.12.10`.

```powershell
gh auth status
```

Si no hay sesión, `gh auth login` y se sigue el asistente con el navegador.

## 3. El repositorio y su esqueleto

**Es el paso Santiago 1**, antes que nada, porque los otros dos lo esperan. El repositorio ya existe: `e2e_chat`, público, con el remoto `https://github.com/sauribee/e2e_chat.git`, la rama `main` y los cuatro planes en `planes/`.

**1. Las carpetas:**

```powershell
Set-Location C:\Users\surib\Proyectos\e2e_chat
```

```powershell
git pull
```

```powershell
New-Item -ItemType Directory -Path e2echat, tests, scripts, dashboard, demo, docs\informe, docs\capturas
```

Git no guarda carpetas vacías: en `tests\`, `docs\informe` y `docs\capturas` va un archivo vacío `.gitkeep` hasta que tengan contenido. En `e2echat\` va un `__init__.py` vacío.

**2. `requirements.txt`**, con las versiones vigentes en PyPI al 5 de diciembre de 2026 (`websockets` 17.4, `pytest` 9.2.0, `pytest-asyncio` 1.5.0, `ruff` 0.17.6):

```
cryptography>=50,<51
websockets>=17,<18
pytest>=9,<10
pytest-asyncio>=1.5,<2
ruff>=0.17,<0.18
```

**3. `pyproject.toml`**:

```toml
[project]
name = "e2echat"
version = "0.1.0"
requires-python = ">=3.12,<3.13"

[tool.pytest.ini_options]
pythonpath = ["."]
testpaths = ["tests"]
asyncio_mode = "auto"
asyncio_default_fixture_loop_scope = "function"

[tool.ruff]
line-length = 100
target-version = "py312"
# Apply the exclusions below also to files passed by name, as editors do when saving.
force-exclude = true

[tool.ruff.lint]
select = ["E", "F", "I", "B", "UP"]

[tool.ruff.format]
# The Python blocks inside the plans are written by hand; ruff must not rewrite them.
exclude = ["planes/**"]
```

`pythonpath = ["."]` deja importar `e2echat` en las pruebas sin instalar el paquete, y `asyncio_mode = "auto"` corre las pruebas `async def` de Juan sin decorador. `ruff format` 0.17 formatea también los bloques de Python dentro de los `.md`: la exclusión de `planes/` evita que reescriba los planes, y `force-exclude` la aplica también cuando un editor le pasa el archivo por su nombre.

**4. `.gitignore`**:

```
.venv/
__pycache__/
*.pyc
.pytest_cache/
.ruff_cache/
state/
state-*/
logs/
logs-*/
robado/
ensayo/
*.pcapng
!docs/capturas/*.pcapng
```

`state-*/` y `logs-*/` cubren las carpetas de la escena del intermediario (`state-mitm`, `logs-mitm`). Una captura en `docs/capturas/` sí entraría en Git.

**5. `scripts/install.ps1`**, completo:

```powershell
# Create the virtual environment, install the pinned dependencies and run the tests.
# Usage, from the repository root:
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

# The project is pinned to Python 3.12.
$version = & python -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ($version -ne "3.12") {
    Write-Error "Python 3.12 is required, found $version. Install it from python.org."
}

if (-not (Test-Path ".venv")) {
    & python -m venv .venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
$py = Join-Path ".venv" "Scripts\python.exe"

& $py -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Exit code 5 means that no test was collected yet, which is fine on day 1.
& $py -m pytest -q
if ($LASTEXITCODE -eq 5) { Write-Host "No tests yet." ; exit 0 }
exit $LASTEXITCODE
```

En Windows PowerShell 5.1 un programa externo que falla no detiene el script aunque `$ErrorActionPreference` sea `Stop`; por eso cada paso mira `$LASTEXITCODE`.

**6. Un README provisional.** Los cuatro planes ya están en `planes/`. El `README.md` que hay, de una sola línea, se reemplaza por uno de pocas líneas: qué es el proyecto, `install.ps1` y un enlace a `planes/`. El README completo es del paso Santiago 17 (sección 15).

**7. Probar, subir e invitar:**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

```powershell
git add .
```

```powershell
git commit -m "feat: esqueleto del repositorio y script de instalación"
```

```powershell
git push
```

Para invitar a Daniel y a Juan como colaboradores, con sus usuarios de GitHub: como el repositorio es público, cualquiera puede clonarlo, pero solo los colaboradores pueden subir ramas (`{owner}` y `{repo}` los rellena `gh` con los del repositorio de la carpeta actual):

```powershell
gh api --method PUT "repos/{owner}/{repo}/collaborators/USUARIO_DE_DANIEL" -f permission=push
```

```powershell
gh api --method PUT "repos/{owner}/{repo}/collaborators/USUARIO_DE_JUAN" -f permission=push
```

También se puede desde github.com, en *Settings*, *Collaborators*. Después compartes en el grupo la dirección para clonar, `https://github.com/sauribee/e2e_chat.git`.

**8. Comprobar `websockets` 17.** La API asyncio (`websockets.asyncio.server.serve` y `websockets.asyncio.client.connect`) existe desde la versión 13, pero no se ha probado con la 17. En el paso Santiago 2, `scripts/echo_check.py`:

```python
# Minimal check that the websockets asyncio API works on this machine.
import asyncio

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve


async def echo(websocket):
    async for message in websocket:
        await websocket.send(message)


async def main():
    async with serve(echo, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        async with connect(f"ws://127.0.0.1:{port}") as websocket:
            await websocket.send("ping")
            print(await websocket.recv())


asyncio.run(main())
```

```powershell
.venv\Scripts\python scripts\echo_check.py
```

Tiene que imprimir `ping`. Si falla, se mira el *changelog* de `websockets` antes de escribir una línea del servidor, y lo que cambie se anota en el plan maestro.

**Ramas.** Una por entrega, con tu nombre delante: `santiago/protocol`, `santiago/server`, `santiago/client`, `santiago/attacker`, `santiago/dashboard`, `santiago/readme`. Commits en español con la forma `tipo: descripción`, *pull request* hacia `main` y revisión de Juan (o de Daniel, el panel).

## 4. Tus archivos y en qué paso los entregas

| Archivo | En `main` al terminar el paso | Lo usa | Contrato |
|---|---|---|---|
| Esqueleto e `install.ps1` | **Santiago 1** | Todos | Maestro, 4.7 |
| `demo/guion.json` | Santiago 3; se confirma en la sesión de contrato (Común 1) | Juan, el panel | Maestro, 5.16 |
| `protocol.py` | Santiago 4 | Eve, clientes, atacante, panel | Maestro, 5.8 y 5.9 |
| `fake_session.py` | Santiago 5 | Tus clientes hasta la sesión real | Maestro, 5.11 |
| `server.py` | **Santiago 7** | Clientes, pruebas de Juan (Juan 13) | Maestro, 5.17 y 6.7 |
| `client.py` con `FakeSession` | **Santiago 10** | Tus pruebas en un computador hasta la sesión real (Santiago 13) | Maestro, 5.17 y 6.8 |
| `client.py` con la sesión real | **Santiago 13** | Todo; pruebas de Juan (Juan 14) | Maestro, 5.6 |
| `attacker.py` | **Santiago 15** | El panel; pruebas de Juan (Juan 15) | Maestro, 5.17 y 6.9 |
| `--evil swap-bundle` | **Santiago 16** | La escena del intermediario (Daniel 12) | Maestro, 6.6 |
| Panel, fase 1 (paneles 1, 2, 5 y 6) | **Santiago 16** | Ensayos (Común 4); pruebas de Juan (Juan 15) | Maestro, 6.10 |
| Panel, fase 2 (paneles 3 y 4) | Santiago 17 | Presentación | Maestro, 6.10 |
| `README.md` completo | Santiago 17 | Entrega | Maestro, 13 |

Los pasos en negrita son **entregas que otro espera** (sección 9.3 del maestro): cuando una esté en `main`, avisas en el grupo, y si ves que se va a demorar, avisas a quien la espera.

## 5. Lo que recibes de los demás

| Paso | De quién | Qué | Lo necesitas para |
|---|---|---|---|
| Daniel 3 | Daniel | `encoding.py` | `b64e`, `b64d` y `u32` en la sesión falsa (Santiago 5); `b64d` en el servidor y en el atacante |
| Daniel 4 | Daniel | `keys.py` | `IdentityPublicKey` en la sesión falsa (Santiago 5); que el cliente genere identidad y preclaves y se registre (Santiago 8) |
| Daniel 6 | Daniel | `fingerprint.py` | `/safety` (Santiago 10 y Común 3) |
| Daniel 8 | Daniel | `session.py` | Cambiar `FakeSession` por la sesión real (Santiago 13) |
| Daniel 9 | Daniel | `mitm.py` | `--evil swap-bundle` (Santiago 16) |
| Juan 10 | Juan | `mirror.py` | El atacante (Santiago 14) |
| Juan 11 | Juan | `baselines.py` | La comparación (Santiago 15) |
| Juan 13 a Juan 15 | Juan | `test_server.py`, `test_client.py`, `test_integration.py`, `test_attacker.py`, `test_dashboard.py` | Cerrar tus módulos |

## 6. `protocol.py`

Los mensajes de la red (sección 5.8 del maestro) y los registros de eventos (sección 5.9). Solo biblioteca estándar y `errors.py`, por `ProtocolError`.

```python
MESSAGE_TYPES = frozenset({
    "hello", "register", "upload_prekeys", "fetch_bundle", "bundle", "fetch_identity",
    "identity", "send", "deliver", "ack", "prekeys_low", "ok", "error",
})
REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {...}   # from the table of section 5.8

def encode_message(message: dict) -> str: ...   # json.dumps, compact, ensure_ascii=False
def decode_message(text: str) -> dict: ...      # raises ProtocolError on bad JSON, type or fields
def utc_now() -> str: ...                       # ISO 8601 in UTC with milliseconds

class EventLog:
    def __init__(self, path: Path) -> None: ...  # creates the folder, opens in append mode, UTF-8
    def write(self, event: str, **fields) -> dict: ...  # adds "time" and "event", one line, flush
    def close(self) -> None: ...

def read_events(path: Path) -> list[dict]: ...   # every event of a JSONL file, in order
```

- `REQUIRED_FIELDS` sale de la columna «Campos» de la tabla de la sección 5.8 del maestro: `hello` pide `user`; `register`, `user`, `identity`, `signed_prekey` y `one_time_prekeys`; `send`, `to` y `message`; y así cada tipo.
- `utc_now()` es `datetime.now(timezone.utc).isoformat(timespec="milliseconds")`, por ejemplo `2026-12-05T21:31:07.123+00:00`. El panel ordena por este campo.
- `EventLog.write` hace `flush()` después de cada línea: el atacante y el panel leen el archivo mientras Eve escribe.
- Los registros llevan `ensure_ascii=False`, porque `mitm_read` y `attempt` traen texto en español.

**Comprobación a mano**: `decode_message(encode_message({"type": "hello", "user": "alice"}))` devuelve el mismo diccionario, y `decode_message('{"type": "nada"}')` lanza `ProtocolError`.

## 7. `fake_session.py`

Una sesión con la **misma interfaz** que la `Session` de Daniel (sección 5.6 del maestro) y sin criptografía (sección 5.11). Con ella pruebas a Eve y los clientes desde el principio, y en el paso Santiago 13 la cambias por la real con una sola línea del cliente:

```python
from e2echat.fake_session import FakeSession as Session, FakeWireMessage as WireMessage
```

pasa a ser

```python
from e2echat.session import Session, WireMessage
```

Hecho en el paso Santiago 13: desde entonces ningún módulo importa `fake_session.py`.

**Qué hace cada método**:

- `FakeSession.start(me, bundle)`: guarda la identidad pública de `bundle` como `peer` y marca que los mensajes llevan un `initial` falso, `{"fake": true, "token": ..., "identity": ...}`, con un identificador al azar y la identidad pública de Alice (así Bob sabe con quién habla: `peer_identity`, `known_identities` y `/safety`), hasta recibir la primera respuesta.
- `encrypt(plaintext)`: devuelve un `FakeWireMessage` cuyo texto cifrado es `b"FAKE:" + plaintext` y cuyo encabezado mide $40$ bytes como el real: $32$ bytes de una «clave de trinquete» falsa, `hashlib.sha256` de la identidad pública propia y del número de turno (la sesión no recibe el nombre del usuario), y `pn` y `n` en $4$ bytes cada uno. **La clave falsa cambia con cada cambio de turno**, de modo que el panel ya muestra un color por turno con datos falsos.
- `FakeSession.accept(me, store, message)` y `decrypt(message)`: quitan el prefijo `FAKE:`; `accept` exige `initial`. Como en la real, el descifrado es transaccional y un mensaje repetido lanza `DecryptionError`.
- `matches_initial`, `peer_identity`, `to_dict` y `from_dict`: como en la real.
- `ratchet`: un objeto con `summary()` que devuelve los mismos campos que el real (`RK`, `CKs` y `CKr` en `null`), para que `/state` funcione; los contadores siguen el algoritmo real, claves saltadas incluidas, así que el aviso «faltan N mensajes» ya funciona.

`FakeWireMessage.to_dict()` tiene la forma del mensaje de la sección 5.8 del maestro: `{"initial", "header", "ciphertext"}`.

## 8. `server.py`

Eve como servidor. El diseño está en la sección 6.7 del maestro, y las firmas de `RelayServer` y `start`, en su sección 5.17. Usa `websockets.asyncio.server.serve`.

**Estado en memoria**:

| Atributo | Contenido |
|---|---|
| `users` | De usuario a su registro: identidad pública, preclave firmada y la lista de preclaves de un solo uso, todo como llegó en `register` (diccionarios con base64). |
| `queues` | De destinatario a la lista de mensajes pendientes: `msg_id`, `from`, `timestamp` y `message`. |
| `connections` | De usuario a su conexión abierta. |
| `next_msg_id` | Empieza en $1$. |
| `forged_for` | Conjunto de usuarios a quienes Eve entregó el paquete falso (escena del intermediario). |
| `fake` | La `mitm.FakeIdentity` de Daniel, solo si `evil` es `"swap-bundle"`. |

**`handler(websocket)`**: un bucle `async for raw in websocket`, `decode_message`, y un despacho por tipo a métodos `_on_hello`, `_on_register`, `_on_upload_prekeys`, `_on_fetch_bundle`, `_on_fetch_identity`, `_on_send` y `_on_ack`. Una `ProtocolError` se contesta con `{"type": "error", "reason": ...}` y la conexión sigue. Al cerrarse la conexión vigente de un usuario, se quita de `connections` y se registra `disconnected`; una conexión ya reemplazada por otra más nueva del mismo usuario se cierra sin registrar nada.

**Cada tipo de mensaje**:

| Llega | Eve hace | Registra |
|---|---|---|
| `hello` | Asocia la conexión al usuario; contesta `ok` con `request: "hello"`, `registered` (si lo conoce) y `pending` (cuántos tiene en cola); después le envía sus `deliver` pendientes, en orden de llegada o al azar con `shuffle`. | `connected` |
| `register` | Guarda (o reemplaza) el registro del usuario; contesta `ok`. | `registered`, con `user`, `identity`, `signed_prekey` y el número de `one_time_prekeys` |
| `upload_prekeys` | Añade las preclaves al registro del usuario de la conexión, que tiene que estar registrado (si no, contesta `error`); una preclave cuyo identificador Eve ya tiene se ignora, como un `ack` repetido, para no entregar dos veces la misma si el cliente reintenta. Contesta `ok`. | |
| `fetch_bundle` | Arma el paquete con la preclave firmada y **saca** la preclave de un solo uso de menor identificador (o `null` si no hay). Si al dueño le quedan menos de $5$ y está conectado, le envía `prekeys_low` con `remaining`, en cada paquete mientras siga por debajo. El `bundle` sale al final, después del registro y del aviso: como el `ok` del `send`, si quien lo pidió se cae, lo demás ya está hecho. Si Eve no conoce al usuario pedido, contesta `error`. Con `evil` y el paquete de la víctima pedido por otro: entrega `fake.bundle()` y añade al que lo pidió a `forged_for`. | `bundle_served`, con `forged` |
| `fetch_identity` | Contesta `identity` con la identidad registrada (la falsa, si es la de la víctima, `evil` está activo y la pide otro); si Eve no conoce al usuario, `error`. | |
| `send` | Asigna `msg_id` y la hora; registra. Si `msg_id` está en `drop`, registra `dropped` y no lo encola. Si `evil`, el destinatario es la víctima y el remitente está en `forged_for`, lee el mensaje con `fake.read(...)`, registra `mitm_read` y **no lo entrega**. Si no, lo encola y, si el destinatario está conectado, se lo envía como `deliver`. En los tres casos contesta al final `ok` con `msg_id`: así, si el remitente se cae, no deja a medias lo que Eve hace con el mensaje (en el caso normal, ya está en la cola). | `stored` con `msg_id`, `from`, `to`, `size` (bytes del texto cifrado), `initial`, `header` y `ciphertext`; después, según el caso, `dropped` o `mitm_read` |
| `ack` | Quita el mensaje de la cola de quien confirma. | `delivered` |

**Entrega «al menos una vez»**: un mensaje sale de la cola solo con su `ack` (sección 6.4 del maestro). Si el cliente se cae antes, en su próximo `hello` lo recibe otra vez, y el cliente lo descarta por `msg_id` si ya lo había procesado (regla R3).

**`start(relay, host, port)`**: `return await serve(relay.handler, host, port)`. Con `port=0` el sistema elige un puerto libre, que las pruebas de Juan leen de `server.sockets[0].getsockname()[1]`.

**Línea de órdenes** (con `argparse`):

```
python -m e2echat.server [--host 127.0.0.1] [--port 8765] [--log logs/server_log.jsonl]
                         [--drop K]... [--shuffle] [--evil swap-bundle] [--victim bob]
```

`--drop` se puede repetir. Por omisión Eve escucha solo en `127.0.0.1`; para el montaje de tres computadores se pasa `--host 0.0.0.0`. Al arrancar, Eve imprime en qué dirección escucha y qué opciones tiene activas; con Ctrl+C cierra el registro y sale.

**Comprobación a mano** antes de los clientes (paso Santiago 6): con Eve arrancada, en dos consolas de Python, dos conexiones con `connect`, un `hello` de cada una, un `send` de una a la otra y el `ack`; después, abrir `logs\server_log.jsonl` y ver los eventos.

**Criterios fijados en el paso Santiago 16** (`swap-bundle`, adelantado contra el contrato antes que `mitm.py`, y lo que encontró `test_server.py`):

- `session` y `mitm` se importan solo con `--evil swap-bundle`, dentro de `RelayServer`: el resto de Eve corre sin ellos. Si faltan, la línea de órdenes dice qué módulo falta (pasos Daniel 8 y 9) y sale con código $1$, sin traza y sin crear el registro.
- Quien pide el paquete de la víctima y no es ella recibe `fake.bundle()` y entra en `forged_for`. `fetch_identity` de la víctima, pedida por otro, da la identidad falsa aunque quien la pida no esté en `forged_for`. La víctima siempre recibe lo suyo.
- El paquete falso no toca las preclaves reales de la víctima: `bundle_served` lleva el identificador de la preclave falsa, en `one_time_prekeys_left` las reales que le quedan a la víctima y `forged` verdadero. La víctima no recibe `prekeys_low` por él.
- `drop` va primero: un mensaje perdido no se lee. Un mensaje para la víctima de alguien de `forged_for` no se encola ni se entrega, y `mitm_read` lleva solo `msg_id` y `plaintext`, con el carácter de reemplazo en los bytes que no son UTF-8. Si `fake.read` falla, Eve lo escribe en su terminal, contesta `ok` igual y sigue; no hay evento.
- Al arrancar, Eve imprime «Suplanta a bob (swap-bundle).».
- Hallazgo de Juan al revisar a Eve (Juan 13): solo la conexión vigente de un usuario registra `disconnected` al cerrarse. Si un cliente vuelve antes de que Eve note que la conexión vieja se cayó (un portátil que sale del hotspot tarda en detectarse), el `hello` nuevo la reemplaza, y cuando la vieja por fin se cierra no registra nada: si lo hiciera, el panel 1 mostraría fuera de línea a un usuario conectado.

## 9. `client.py`

El cliente de consola de Alice y de Bob. El diseño está en la sección 6.8 del maestro; el formato del archivo de estado, en su sección 5.15; las firmas de `ChatClient`, en su sección 5.17.

**Línea de órdenes**:

```
python -m e2echat.client USUARIO --server ws://192.168.x.y:8765 [--state-dir state]
```

`--state-dir` deja usar otra carpeta de estado, como `state-mitm` en la escena del intermediario.

**Estructura de `ChatClient`**:

- **Estado**: se carga de `state/<usuario>.json` si existe; si no, se crean la identidad (`IdentityKeyPair.generate()`) y el almacén de preclaves (una preclave firmada y $20$ de un solo uso), y se guarda. Un archivo de otro usuario o de otra versión lanza `ValueError`, también uno de la versión 1: nunca se reemplaza en silencio, porque se perderían las claves y las sesiones. El archivo es JSON con sangría de dos espacios, saltos de línea LF y `seen_msg_ids` y `sent_msg_ids` ordenados.
- **Sesiones**: con cada contacto, una activa en `sessions`, con la que se envía, y hasta $5$ archivadas en `archived_sessions` (`MAX_ARCHIVED_SESSIONS`), de la más reciente a la más vieja (secciones 5.6 y 5.15 del maestro). `_activate` pone una sesión como activa y archiva la que lo era; si quedan más de $5$, sale la más vieja.
- **Guardado atómico**: se escribe en `state/<usuario>.json.tmp` y se reemplaza con `os.replace`. Así una copia del archivo hecha en cualquier momento es coherente: es lo que permite el robo con la memoria USB. En Windows, `os.replace` falla con `PermissionError` mientras otro proceso tiene abierto el archivo (la copia a la USB, un antivirus), así que el guardado reintenta durante un segundo como máximo.
- **Una tarea receptora** que lee la conexión sin parar: los `deliver` van a `_on_deliver`; `prekeys_low` lanza en una tarea aparte la reposición de $20$ preclaves (no se puede esperar una respuesta dentro de la propia tarea receptora); las demás respuestas (`ok`, `bundle`, `identity`, `error`) resuelven el futuro de la petición que las espera. Las peticiones salen de una en una, con un `asyncio.Lock`. Un `error` de Eve llega a quien pidió como `ProtocolError`, y una conexión perdida, como `ConnectionError`, en vez de dejar la petición esperando.
- **Reposición de preclaves**: guarda las privadas nuevas **antes** de subir las públicas con `upload_prekeys`, por la misma razón que la regla R1: si el cliente cayera entre subir y guardar, Eve entregaría preclaves cuyas privadas ya no existen. Va una a la vez: como Eve repite `prekeys_low` con cada paquete mientras queden menos de $5$, un aviso que llega durante una reposición se ignora.

**Métodos**:

- `connect()`: abre la conexión con `websockets.asyncio.client.connect`, arranca la tarea receptora y envía `hello`. Si el `ok` dice `registered` falso (usuario nuevo, o Eve reiniciada), envía `register` con `identity.public().to_dict()`, `store.public_signed_prekey()` y `store.public_one_time_prekeys()`. También lo envía cuando la identidad se acaba de crear, aunque Eve ya conozca al usuario: si la carpeta de estado se vació con la misma Eve corriendo, Eve aún tiene el paquete del estado borrado, y quien lo pidiera cifraría para claves que ya no existen. Además, ese `registered` falso dice que es otra Eve, que numera desde $1$: el cliente **vacía `seen_msg_ids` y `sent_msg_ids`** y guarda, porque si no la regla R3 descartaría como duplicados los mensajes nuevos y los enviados fecharían mal el robo en el registro nuevo; no se pierde nada, porque una Eve nueva tiene las colas vacías. Se hace en la tarea receptora al leer ese `ok`, antes de los `deliver` pendientes que llegan detrás (en `connect()` habría una carrera con ellos).
- `send_text(to, text)`: si el cliente no está conectado, lanza `ConnectionError` **antes de cifrar** (una clave gastada en un mensaje que no sale el otro la vería como mensaje faltante). Si no hay sesión con `to`, pide `fetch_bundle`, lo lee con `PreKeyBundle.from_dict` y crea la sesión con `Session.start`; si Eve no conoce a `to`, su `error` sube como `ProtocolError`, y una `SignatureError` sube sin crear la sesión ni guardar ni enviar (la consola la muestra como aviso). Si mientras llegaba el paquete el otro escribió primero y ya hay sesión, se usa esa. Después cifra con la sesión activa, `wire = session.encrypt(text.encode("utf-8"))`; **guarda el estado** (R1); envía `send`, espera el `ok`, anota en `sent_msg_ids` el `msg_id` que trae y guarda otra vez. Así el atacante sabe que una copia del estado hecha desde ahí es posterior a ese mensaje (sección 5.15 del maestro).
- `_on_deliver(msg)`:
  1. Si `msg_id` ya está en `seen_msg_ids`, envía el `ack` y lo descarta en silencio (R3).
  2. `wire = WireMessage.from_dict(msg["message"])` y `_decrypt_from`, con la regla de la sección 5.6 del maestro: un mensaje con `initial` va a la sesión, activa o archivada, que ese `initial` creó (`matches_initial`), y a una nueva con `Session.accept` si ninguna lo creó; uno sin `initial` se prueba con la activa y después con las archivadas. La que descifra queda como activa (`_activate`).
  3. Si falla con un error del núcleo (`DecryptionError`, `UnknownPreKeyError`, `TooManySkippedError`, `SignatureError` y, en general, cualquier `E2EChatError`, como el `EncodingError` de un mensaje mal formado), avisa en la consola, anota el `msg_id` como visto, guarda y envía el `ack`: el mensaje se descarta y las sesiones siguen intactas, porque el descifrado es transaccional. Si nada descifra, el aviso lleva el error de la sesión activa.
  4. Si descifra: añade el `msg_id` a `seen_msg_ids`, **guarda** y solo entonces envía el `ack` (R2); pone `(remitente, texto)` en la cola de entrada y lo muestra. El texto se decodifica con `errors="replace"`, para que uno que no sea UTF-8 no rompa el cliente.
  5. **Aviso de clave saltada**: si `session.ratchet.summary()["skipped"]` creció, muestra «Aviso: faltan N mensajes de alice; sus claves quedan guardadas.» (con uno solo, «Aviso: falta 1 mensaje de alice; su clave queda guardada.»). Es lo que ve Bob en el paso 3 de la demostración.
  6. **Identidad conocida**: la primera identidad de cada contacto se guarda en `known_identities`; si después llega otra para el mismo nombre, avisa que la identidad cambió y que conviene comparar los números de seguridad. Se anota cada vez que una sesión pasa a ser la activa: al crearla, con `start` en `send_text` o con `accept` aquí, y al reactivar una archivada. La nueva reemplaza a la vieja, para avisar una sola vez por cambio, como Signal.
- `_show(línea)`: escribe en la consola los mensajes recibidos y los avisos; la consola (paso Santiago 10) puede cambiarla para redibujar su `>`.
- `next_message()`: espera la cola de entrada; lo usan las pruebas de Juan.
- `safety_number(peer)`: la identidad del otro es la de la sesión, si la hay (`session.peer_identity()`), o la que devuelve `fetch_identity`; devuelve `format_safety_number(safety_number(usuario, propia.to_bytes(), peer, del_otro.to_bytes()))`.
- `close()`: guarda y cierra.

**Órdenes de la consola**: la entrada se lee en un hilo propio de tipo *daemon* que entrega cada línea al bucle de eventos, para no bloquear la tarea receptora. No con `asyncio.to_thread(input, "> ")`: `asyncio` espera a sus hilos al terminar, y tras Ctrl+C el programa se quedaba esperando una línea (medido en el paso Santiago 10: con la entrada abierta seguía vivo a los 15 s; con el hilo propio sale en 0.3 s). El hilo pide la línea solo cuando la consola la espera, así que el `> ` nunca aparece antes de la salida de la orden anterior, y un mensaje que llega con el `> ` en pantalla se escribe en su propia línea y el `> ` se redibuja (la consola reemplaza `_show`).

| Orden | Efecto |
|---|---|
| texto sin barra | Lo envía al contacto actual; sin contacto, recuerda usar `/chat`. |
| `/chat bob` | Elige contacto; si no hay sesión, pide el paquete y la crea en ese momento (`_ensure_session`, que `send_text` también usa). Si Eve todavía no conoce a `bob`, el contacto queda elegido igual, se avisa y la sesión se crea en el siguiente envío. |
| `/safety bob` | Muestra el número de seguridad en doce grupos de cinco cifras. |
| `/state` | `session.ratchet.summary()` del contacto actual, en una línea con sus mismas claves (las del panel y el atacante) y `null` donde no hay valor. |
| `/help` | La lista de órdenes. |
| `/quit` | Guarda y sale. El fin de la entrada (Ctrl+Z y Enter) hace lo mismo, y Ctrl+C también cierra y guarda, sin traza. |

`/chat` y `/safety` sin nombre muestran su uso, y una orden desconocida remite a `/help`. Los errores se muestran por tipo: el `error` de Eve como «Eve: ...»; una `SignatureError` como aviso de que el paquete no verifica y de que no se creó la sesión ni se envió nada; una conexión perdida con «Se perdió la conexión con Eve» y la indicación de salir y volver a entrar; otro error del núcleo como «Error: ...». Si Eve no responde al arrancar, el cliente lo dice y sale con código $1$.

**Paso Santiago 13**: el cliente pasó a la sesión real cambiando solo las importaciones de `FakeSession` (sección 7); nada más cambió, porque la sesión falsa tenía la misma interfaz. Se comprobó en un computador con procesos, como en las secciones 8.1 y 8.2 del maestro (Eve con `--drop 7`, los dos clientes, el atacante con `--follow` y el panel): el guion entero; el aviso de clave saltada con A6; el `initial` real en A1 a A3 y ya no desde la primera respuesta de Bob; ningún texto en claro en el registro de Eve; la tabla de la sección 6.9 del maestro en el atacante y en los paneles 2, 3 y 5; `/safety` igual en los dos y distinto con `--evil swap-bundle`; y el reinicio de los dos clientes con una Eve nueva, que recarga las sesiones y vacía `seen_msg_ids`.

**Versión 2 del contrato**: las sesiones archivadas y `sent_msg_ids` llegaron después de Santiago 13, con el visto bueno de Daniel y de Juan, para resolver el inicio simultáneo y fechar bien el robo (preguntas 13 y 14 de la sección 10.4 del maestro). Solo cambiaron `client.py` y `attacker.py`. Lo prueban `test_simultaneous_start_converges`, `test_archive_keeps_five_sessions` y `test_rejects_state_of_version_1` en `test_client.py`, y se comprobó otra vez el guion entero con procesos: la tabla y el panel no cambian, y el estado de Bob robado después de A6 tiene `sent_msg_ids` igual a $[4, 5]$ y ninguna sesión archivada.

## 10. `attacker.py`

Eve como atacante. El diseño está en la sección 6.9 del maestro; las firmas, en su sección 5.17. **La lógica de descifrado no es tuya**: es el `PassiveMirror` de Juan (sección 5.13 del maestro). Tú lees, ordenas, decides lo que el espejo necesita saber y escribes.

**`attack(state_path, log_path, victim, peer)`**:

1. Carga el estado robado (JSON) y toma las sesiones con el contacto: la activa, `Session.from_dict(state["sessions"][peer])`, y después las archivadas de `state["archived_sessions"]`, en el orden en que el cliente las prueba.
2. Un `PassiveMirror(session.ratchet, session.ad)` por sesión, el de la activa primero.
3. **El momento del robo**: `theft = max([*state["seen_msg_ids"], *state["sent_msg_ids"]], default=0)`. Un mensaje es posterior al robo si su `msg_id` es mayor (sección 5.15 del maestro).
4. Recorre los eventos `stored` del registro entre la víctima y el contacto, **en orden de `msg_id`** (los espejos avanzan con ellos), y para cada uno: `header = Header.from_bytes(b64d(ev["header"]))`, el texto cifrado, `sent_by_victim = ev["from"] == victim` y `after_theft = ev["msg_id"] > theft`; llama a `attempt(...)` en cada espejo hasta que uno lo lea, y si ninguno lo lee, el motivo es el del espejo de la activa. Un espejo que falla queda como estaba. Arma un `AttackRow` con el texto en UTF-8 si lo leyó.
5. Devuelve la lista de filas.

**`follow(...)`**, el modo de la demostración:

1. Registra `state_loaded` con la víctima en `out_path` (por omisión `logs/attack_log.jsonl`).
2. Si hay `script_path`, calcula una vez `run_comparison(load_script(script_path))` de Juan.
3. Lee el registro de Eve recordando hasta dónde leyó, y cada $0.2$ segundos mira si hay líneas nuevas. Por cada `stored` nuevo de la conversación, llama al espejo, registra un `attempt` e imprime la fila; si hay comparación, registra además los dos `baseline` (`static` y `symmetric`) de esa etiqueta. La etiqueta del $k$-ésimo mensaje de la conversación es la $k$-ésima del guion.
4. Termina con Ctrl+C o cuando se activa `stop` (las pruebas lo usan).

**Línea de órdenes**:

```
python -m e2echat.attacker --state robado/bob.json --log logs/server_log.jsonl --victim bob --peer alice
                           [--follow] [--out logs/attack_log.jsonl] [--comparison demo/guion.json]
```

**La tabla de consola**: `msg_id`, de quién, legible o no, el motivo en español (los textos de la sección 11) y el texto leído. Con el guion tiene que dar exactamente los `reason` de la tabla de la sección 7 del plan de Juan.

**Criterios fijados en el paso Santiago 14** (adelantado contra el contrato, con sustitutos del espejo y de la sesión):

- La conversación son los `stored` entre `--victim` y `--peer`, en cualquier sentido; los demás se ignoran. Las etiquetas cuentan todos los mensajes de la conversación, la misma regla del panel.
- El estado robado se comprueba al cargarlo: `version` $2$, `user` igual a `--victim`, una sesión con `--peer`, `archived_sessions` con una lista por contacto y las listas `seen_msg_ids` y `sent_msg_ids` (`archived_sessions` y `sent_msg_ids` se comprueban desde la versión 2 del contrato). Si falta algo, o una sesión con `--peer` está dañada, `ValueError` con el problema en español.
- Eve no valida el encabezado. Un `stored` cuyo encabezado o texto cifrado no se decodifica no va al espejo: el atacante avisa en la terminal y no escribe `attempt`, pero el mensaje sigue contando para las etiquetas. El panel ya lo muestra como «encabezado ilegible».
- El texto leído se decodifica en UTF-8 con `errors="replace"`, como en el cliente.
- Una Eve por registro, como asegura la sección 17 al apartar `logs`. Con una sola Eve, el orden del archivo es el de `msg_id`, también con `--shuffle`, porque Eve escribe cada `stored` en cuanto le da el número; el atacante sigue el archivo. Si un `msg_id` de la conversación no crece, Eve se reinició sobre el mismo registro: `ValueError`.
- Sin `--follow`, la terminal muestra el momento del robo («Estado robado de bob: había procesado hasta el mensaje 8.») y la tabla: `#`, `de`, `resultado` escrito, `motivo` con los textos de la sección 11 (los mismos del panel; un motivo fuera del contrato sale tal cual) y el texto leído entre comillas.
- La línea de órdenes dice en español, por la salida de error y con código $1$, lo que impide arrancar o seguir: un estado, un registro o un guion que no existen, y los `ValueError` de arriba.

**Criterios fijados en el paso Santiago 15** (la parte del atacante, adelantada con un sustituto de la comparación):

- `baselines` se importa solo con `--comparison`: sin comparación, el atacante no la necesita.
- El `victim` y el `peer` del guion tienen que ser los de `--victim` y `--peer`, o sus etiquetas no casarían con el registro: si no, `ValueError` y no se escribe nada.
- Los dos `baseline` de una etiqueta, `static` y después `symmetric`, van justo después de su `attempt`. Pasado el mensaje $14$ no hay etiqueta ni `baseline`. Un mensaje sin `attempt`, por su encabezado, conserva sus `baseline`.
- `--out` y `--comparison` solo van con `--follow`: sin él, el atacante solo imprime.
- Un registro de Eve que no existe es un error al arrancar también con `--follow` (el atacante arranca después del robo, con Eve ya corriendo), y no se escribe nada. `attack_log.jsonl` se abre para añadir: un atacante reiniciado vuelve a escribir `state_loaded` y sus `attempt`, y el panel los reemplaza sin duplicar.
- Con `--follow`, la terminal dice primero los dos registros, el guion y «Ctrl+C para detenerlo.»; después, el momento del robo, la tabla y una fila por mensaje en cuanto llega; con Ctrl+C, «El atacante se detiene.». El registro de Eve se lee cada $0.2$ s, solo en líneas completas.

## 11. `dashboard.py` y la página del panel

La interfaz web de Eve. El diseño, la regla que lo hace honesto y los seis paneles están en la sección 6.10 del maestro; las firmas, en su sección 5.17. Biblioteca estándar en Python y JavaScript sin *frameworks*.

**`dashboard.py`**:

- `iter_events(log_paths, follow=False)`: lee los dos registros, marca cada evento con su origen en el campo `source` (`"server"` o `"attack"`) y los entrega en orden de `time`; con `follow`, sigue esperando líneas nuevas (y espera a que aparezca `attack_log.jsonl`, que nace al arrancar el atacante).
- `replay_events(folder, speed=1.0)`: lee los dos registros de una carpeta de ensayo, los marca con `source` como `iter_events`, los ordena por `time` y los entrega respetando los intervalos divididos por `speed`.
- `make_server(logs_dir, script_path, port=8080, replay=None, speed=1.0)`: un `ThreadingHTTPServer` atado **solo a `127.0.0.1`**, con `daemon_threads = True`, y un manejador con estas rutas:

| Ruta | Responde |
|---|---|
| `/` | `dashboard/index.html` |
| `/panel.css`, `/panel.js` | Los archivos de `dashboard/` |
| `/guion.json` | `demo/guion.json` |
| `/events` | *Server-Sent Events*: cabeceras `Content-Type: text/event-stream` y `Cache-Control: no-cache`, y por cada evento `data: <JSON>` seguido de una línea en blanco, con `flush()`. Cada navegador que se conecta recibe todo desde el principio, así que recargar la página redibuja el estado entero. Si el navegador se cierra, el error de escritura termina ese hilo. |

**Línea de órdenes**:

```
python -m e2echat.dashboard [--logs logs] [--script demo/guion.json] [--port 8080]
                            [--replay ensayo] [--speed 2]
```

**Criterios fijados en el paso Santiago 11**:

- Los registros son `server_log.jsonl` y `attack_log.jsonl`, dentro de `--logs` o de la carpeta de `--replay`, y el campo `source` sale del nombre del archivo. En vivo, un registro que falta se espera; en la repetición cuenta como vacío.
- Orden por `time`; a igual `time`, primero el evento de Eve, y dentro de un registro el orden del archivo. Con `follow`, primero todo lo que ya hay y después, cada $0.2$ s, lo nuevo, ordenado entre sí.
- En cada vuelta se lee primero el registro del atacante. Un `attempt` se escribe después del `stored` que lo motiva, así que nunca sale antes que él; leyendo al revés, un `stored` escrito entre las dos lecturas llegaría una vuelta tarde.
- Solo se entregan líneas completas, partidas en bytes como en `read_events`.
- `/events` nunca se cierra por su cuenta: tras el último evento de una repetición queda abierto y callado, porque `EventSource` se reconecta solo y la repetición empezaría otra vez. La página borra lo dibujado al abrir cada conexión, así que una reconexión no duplica nada.
- Solo las cinco rutas, con `?...` ignorado; lo demás da `404`. Los archivos llevan `charset=utf-8` y `Cache-Control: no-cache`, y los eventos van en UTF-8 sin escapar. La terminal del panel no registra cada petición.
- Al arrancar, un guion que no existe, una carpeta de `--replay` sin `server_log.jsonl`, una `--speed` no positiva o un puerto ocupado se dicen en español y el panel sale con código $1$. **En Windows, `ThreadingHTTPServer` activa `SO_REUSEADDR`, que deja a un segundo servidor escuchar en el puerto de otro** (medido en el paso Santiago 11): el panel no la activa allí, para que un panel viejo que quedó abierto no siga respondiendo al navegador.
- La página no carga nada de internet. Los paneles 3, 4 y 6 nacen ocultos: el 6 aparece con el primer paquete falsificado y la fase 2 decide dónde van el 3 y el 4. Una línea de estado, al pie de la barra lateral desde el rediseño del 15 de diciembre de 2026, cuenta los eventos de cada registro y avisa si se pierde la conexión con el panel.

**La página.** `index.html` con los seis paneles en una rejilla pensada para $1280 \times 720$ (lo que suele dar un proyector), con letra de al menos $18$ px: la línea de tiempo ocupa la izquierda y el robo, la comparación y el intermediario van a la derecha. Desde el rediseño que Juan fusionó el 15 de diciembre de 2026, una barra lateral a la izquierda de todo lleva el nombre de Eve, los botones de las vistas, la presencia y la línea de estado, y el tema es claro: un proyector en un salón iluminado lava los fondos oscuros. `panel.js`:

- `const source = new EventSource("/events")` y un despacho por el campo `event` de cada mensaje.
- Lee `/guion.json` al cargar, para las etiquetas y los textos rotulados «guion, no lo conoce Eve».
- Analiza cada encabezado de $40$ bytes sin criptografía:

```javascript
// Parse the 40-byte ratchet header: dh (32 bytes), pn and n (4 bytes each, big endian).
function parseHeader(b64) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const view = new DataView(bytes.buffer);
  const dh = Array.from(bytes.slice(0, 32), (b) => b.toString(16).padStart(2, "0")).join("");
  return { dh, pn: view.getUint32(32), n: view.getUint32(36) };
}
```

- **Un color por clave de trinquete**: la primera vez que aparece una `dh`, recibe el siguiente color de una paleta de ocho; cada cambio de color es un paso del trinquete de Diffie-Hellman visto desde fuera.
- Cada tarjeta nace con `stored` («en cola»), pasa a «entregado» con `delivered` o a «perdido» con `dropped`, y se marca legible o ilegible con `attempt`.
- Los textos de cada `reason`:

| `reason` | Texto en el panel |
|---|---|
| `skipped_key` | Legible: clave saltada que Bob tenía guardada |
| `sending_chain` | Legible: cadena de envío robada |
| `receiving_chain` | Legible: cadena de recepción robada |
| `stolen_ratchet_key` | Legible: Diffie-Hellman con la clave de trinquete robada |
| `deleted_key` | Ilegible: su clave se borró antes del robo |
| `new_ratchet_key` | Ilegible: par de trinquete generado después del robo |

- Al primer `new_ratchet_key` después del robo, el aviso grande «Eve perdió el hilo: clave de trinquete nueva».
- Panel 5: una fila por etiqueta con las tres columnas, que se llenan con los `baseline` y los `attempt`.
- Panel 6: aparece con el primer `bundle_served` falsificado y muestra cada `mitm_read`.
- Fase 2: el panel 3 (las cadenas como cajas encadenadas, llenas o vacías según lo que Eve lee) y el panel 4 (el paquete de Bob con el contador de preclaves bajando y los cuatro Diffie-Hellman con las públicas que Eve ve: las del evento `registered` y las del `initial` de A1). Juan revisa el panel 3.

**Comprobación a mano**: con un registro de un ensayo en un computador, `--replay` a velocidad $4$ y la página abierta; las tarjetas tienen que aparecer en orden y con los colores de cada turno.

**Criterios fijados en el paso Santiago 12** (panel 1):

- Una tarjeta por `stored`, en orden de llegada (el de `msg_id`), con la más nueva abajo; la lista la sigue salvo que se haya subido a mirar. Dos renglones: la etiqueta, `#msg_id`, remitente y destinatario, la hora local del `time`, el tamaño y el estado; la clave de trinquete abreviada a $8$ cifras hexadecimales con su color, $pn$, $n$ y el texto cifrado en base64, que se desvanece al llegar al borde. Desde el rediseño, las tarjetas van en tres carriles, «Alice», «Eve, en medio» y «Bob»: las de Alice salen de la izquierda, las de Bob de la derecha, y entre ellas se ve la línea de Eve. Si el carril es más angosto que el primer renglón, como en una ventana de $1024$ px de ancho, ese renglón se parte en dos; antes de la revisión del panel, la ruta se encogía hasta quedar pintada debajo de la hora (medido a $1024 \times 768$).
- Los estados son «en cola», «entregado» y «perdido», escritos y no solo en color; una tarjeta sale de la cola una sola vez.
- Los colores son una paleta categórica validada de ocho (`#257de0`, `#f47230`, `#00b894`, `#f2a600`, `#ee7fac`, `#008a17`, `#6a4ce2`, `#ec4647`), en el orden en que aparece cada clave. El guion da justo ocho claves; una novena vuelve al primer color. La clave va escrita junto a su color, porque cuatro de los tonos quedan bajo $3{:}1$ de contraste sobre blanco.
- El $k$-ésimo `stored` entre `victim` y `peer` del guion lleva la $k$-ésima etiqueta, la misma regla del atacante, en una ficha punteada; la leyenda del panel dice «A1 es del guion: Eve no lo conoce.», con una ficha de muestra, y cada ficha lleva «guion, no lo conoce Eve» como ayuda al pasar el ratón. Sin guion o pasado el mensaje $14$, la tarjeta va sin etiqueta. La página lee el guion antes de abrir `/events`, para que las primeras tarjetas ya lleven etiqueta.
- En la barra lateral, bajo «Conectados», cada usuario lleva un punto y las palabras «en línea» o «fuera de línea», nunca solo el color, y cuántos mensajes le esperan; un destinatario que nunca se conectó cuenta como fuera de línea. Antes del rediseño, esta línea iba sobre las tarjetas.
- Eve valida el base64 del texto cifrado, pero no el del encabezado: uno que no es base64 o no mide $40$ bytes da «encabezado ilegible» o «encabezado de N bytes», sin color. Un `delivered` o un `dropped` sin tarjeta se ignora. Si Eve se reinicia sobre el mismo registro y repite un `msg_id`, la tarjeta nueva no borra la vieja y lo que sigue va a la nueva.
- **La columna de la línea de tiempo es `minmax(0, 1fr)`.** Con `3fr 2fr`, una línea larga sin cortes ensanchaba el panel 1 hasta sacar de la pantalla a los de la derecha (medido en el paso Santiago 12 con un texto cifrado de $400$ caracteres). Desde el rediseño, la columna derecha mide $500$ px fijos, porque a $490$ px el renglón de $DH_3$ del panel 4 se parte en dos, y la barra lateral mide $160$ px: a $1280 \times 720$, la línea de tiempo queda de $620$ px.

**Criterios fijados en el paso Santiago 15** (paneles 2 y 5, adelantados contra el contrato antes que el atacante):

- Cada `attempt` añade a su tarjeta un tercer renglón con «Legible» o «Ilegible», escrito. Si Eve lo leyó, sigue el texto que leyó, entre comillas y en negrita; si no, el texto del guion de esa etiqueta, en gris y con la ficha punteada «guion». Un `attempt` repetido (el atacante reiniciado sobre el mismo registro) reemplaza el renglón y no duplica nada.
- Panel 2: «Eve cargó el estado robado de Bob a las HH:MM:SS» con `state_loaded`, y una línea por cada motivo que ocurrió, con los textos de la tabla de esta sección, primero los legibles, y las etiquetas de sus mensajes en orden de `msg_id` (sin guion, `#msg_id`). Un motivo fuera del contrato sale tal cual, al final.
- El aviso «Eve perdió el hilo: clave de trinquete nueva» sale con el primer `new_ratchet_key`: el espejo solo da ese motivo después del robo (antes da `deleted_key`, sección 7 del plan de Juan).
- Panel 5: una tabla traspuesta, con una columna por etiqueta del guion y tres filas, «Fija», «Simétrico» y «Doble», con «sí» o «no». Las dos primeras se llenan con los `baseline` y la tercera con los `attempt`, por la etiqueta de su tarjeta. Una raya gruesa va antes de la primera etiqueta después de `steal_after`. La tabla aparece con el primer dato; sin guion, el panel dice «Sin guion no hay comparación.». Un `baseline` de una etiqueta o de un modo que la tabla no tiene se ignora.
- En la columna derecha, la fila de abajo mide lo que pide la tabla (`auto`) y el panel 2 toma el resto. Las celdas llevan $1$ px de relleno y la tabla el ancho del panel: con $3$ px, las catorce columnas no cabían a $1280 \times 720$ (medido).

**Criterios fijados en el paso Santiago 16** (panel 6):

- Con el primer `bundle_served` falsificado, el panel 6 toma toda la columna derecha y los paneles 2 y 5 se ocultan: la escena va con registros aparte y sin atacante. Arriba, el aviso «Eve en medio: le entregó a Alice un paquete falso de Bob.», uno por cada pareja de quien lo pide y víctima.
- Cada `mitm_read`, en orden de llegada: «#msg_id · Alice → Bob · hora» y debajo el texto que Eve leyó, entre comillas, en negrita y a $28$ px desde el rediseño. Va como texto, nunca como HTML.
- En el panel 1, la tarjeta pasa de «en cola» a «interceptado», en blanco sobre rojo, y deja de contar en la cola del destinatario.
- Desde el primer paquete falso, ninguna tarjeta nueva lleva etiqueta, aunque el panel se arranque con el guion (sección 17): los mensajes de la escena no son los del guion. Las anteriores conservan la suya.

**Criterios fijados en el paso Santiago 17** (paneles 3 y 4, adelantados con `FakeSession` y con un `initial` de la forma de la sección 5.8 del maestro):

- **La columna derecha muestra una vista a la vez**: «Paquete» (panel 4), «Robo» (paneles 2 y 5, como en la fase 1) y «Cadenas» (panel 3). Se elige con tres botones en la barra lateral, bajo «Vistas», o con la tecla del número de su panel: $4$, $2$ y $3$; con Ctrl, Alt o Meta la tecla queda para el navegador. Empieza en Paquete y pasa sola a Robo con `state_loaded`; una elección a mano dura hasta el siguiente clic o el siguiente cambio solo. Cada conexión vuelve a Paquete y, al repetirse los eventos, otra vez a Robo. En la escena del intermediario, el panel 6 toma la columna, los botones se ocultan y las teclas no hacen nada.
- **Los botones no van arriba de la columna**: arriba le quitaban $48$ px a la columna, y con el guion el panel 2 se desbordaba $25$ px y escondía la línea de `new_ratchet_key` (medido a $1280 \times 720$). Primero fueron al pie, que medía $36$ px; desde el rediseño van en la barra lateral, que no le quita alto a ninguna vista. Con el guion, a $1280 \times 720$ ninguna vista se desborda (medido en la revisión del panel).
- **Panel 4.** Es el paquete del usuario del primer `bundle_served` no falsificado; antes de él, el de la víctima del guion si ya se registró, y si no, el del primero que se registró. El título dice de quién es. Lo publicado sale del `registered`: $IK_B$, $SPK_B$ con su número y «firmada con $IK_B$», y cuántas preclaves de un solo uso, con la hora. Cada clave pública va abreviada a $8$ cifras hexadecimales, sin el byte `0x05` de $\mathrm{Encode}(PK)$ si lo trae.
- El contador grande «Quedan $N$» empieza en `one_time_prekeys` y sigue cada `one_time_prekeys_left` de un paquete verdadero del dueño; los falsificados no cuentan. `upload_prekeys` no deja evento, así que una reposición se ve en el pedido siguiente. Desde el rediseño, una barra bajo el contador muestra las que quedan de las publicadas y se pone roja por debajo de $5$, el umbral con que Eve le manda `prekeys_low` al dueño. Después, una línea por pedido: «Alice pidió el paquete a las HH:MM:SS y se llevó la preclave #k.» o «..., sin preclave: no quedaba ninguna.».
- El esquema de X3DH sale del primer `stored` dirigido al dueño que trae `initial` después de su último registro, con las públicas que Eve ve: $DH_1 = DH(IK_A, SPK_B)$, $DH_2 = DH(EK_A, IK_B)$, $DH_3 = DH(EK_A, SPK_B)$ y $DH_4 = DH(EK_A, OPK_B)$, con la preclave de un solo uso por su número, porque `registered` solo las cuenta; y $SK = \mathrm{KDF}(DH_1 \parallel DH_2 \parallel DH_3 \parallel DH_4)$. Sin preclave, la línea de $DH_4$ dice que el paquete no la traía y $SK$ lleva tres. Si el número de la preclave firmada del `initial` no es el publicado, $SPK_B$ va sin cifras. El saludo falso de `FakeSession` da «Saludo falso, sin efímera» con solo $IK_A$. Cierra el recuadro «Eve ve todas las públicas y ninguna privada: no calcula ningún DH ni SK.».
- Un `registered` nuevo del mismo usuario reemplaza lo publicado, el contador, los pedidos y el esquema. Los nombres de las claves y las ecuaciones van en MathML desde el rediseño, armados nodo por nodo y nunca con marcado tomado de los registros: las líneas van a $20$ px y los subíndices a $18$ px, para no bajar del mínimo.
- **Panel 3.** Una fila por clave de trinquete, en el orden de los colores del panel 1, con el color y el nombre de quien la usó; arriba, la fila «X3DH» con $SK$, siempre vacía. Cada fila lleva su raíz «RK» y una caja por mensaje en orden de $n$, con su etiqueta (sin guion, `#msg_id`) y el borde del color de su clave; las raíces se unen con una flecha hacia abajo, la cadena raíz. Llena es oscura con letra blanca y vacía es blanca: se distinguen por el relleno, no solo por el color. Leyenda fija: una caja llena de muestra con «Eve la conoce o la deriva;», una vacía con «no.» y «Las flechas van en un solo sentido: con una clave no se calcula la anterior.»; antes del rediseño, las cajas eran las palabras «Llena» y «vacía». Arriba van las tres fórmulas del trinquete, en MathML: $(RK', CK) = \mathrm{HKDF}(RK, DH)$, $CK_{i+1} = \mathrm{HMAC}(CK_i, \texttt{0x02})$ y $MK_i = \mathrm{HMAC}(CK_i, \texttt{0x01})$.
- Antes de `state_loaded` todo va vacío, con la nota «Antes del robo, todo vacío: Eve no tiene ninguna clave.». Después, una caja está llena si su `attempt` es legible. **La raíz está llena si Eve conoce la cadena desde su primera clave**: algún mensaje de la fila tiene `stolen_ratchet_key`, o el de $n = 0$ se leyó por `sending_chain` o `receiving_chain`. Una cadena robada a mitad, con sus primeras claves ya borradas, deja la raíz vacía aunque se lean las cajas siguientes. Al final de una fila cuyo último mensaje se leyó por la cadena (esos tres motivos) va la caja punteada «siguiente»: Eve ya puede derivar la clave que sigue.
- La raya roja «Diffie-Hellman nuevo: Eve pierde la cadena» va antes de la primera fila con `new_ratchet_key`, y bajo ella no se dibuja la flecha de la raíz. Un mensaje con encabezado ilegible no tiene caja. Con el guion: raíces llenas solo en la segunda clave de Bob (B3 y B4) y en la tercera de Alice (A7); cajas llenas A5, B3, B4 y A7; «siguiente» después de B4 y de A7; la raya antes de B5.
- Se cerró el 15 de diciembre de 2026 con tu revisión del panel entero, que asumiste ese día en lugar de Daniel 13 y Juan 16 y que incluyó el rediseño que Juan fusionó ese día. Con los registros del segundo ensayo completo, la escena del intermediario y la repetición, a $1280 \times 720$ ningún texto baja de $18$ px, ninguna vista se desborda, la página no carga nada de internet y los paneles 2 y 3 dan la tabla de la sección 6.9 del maestro mensaje por mensaje. La revisión corrigió el primer renglón de las tarjetas en pantallas angostas y puso al día estos criterios. El panel 4 ya se comprobó con el `initial` real de la sesión de Daniel (Santiago 13): las cifras de $IK_A$, $EK_A$, $IK_B$ y $SPK_B$ son las del registro de Eve.

## 12. La red

Lo esencial está en la sección 4.3 del maestro; aquí, en el orden en que lo haces en este computador.

**1. Conectar al hotspot** del celular, con los datos móviles apagados si el teléfono lo permite. En la configuración de Windows, la red del hotspot se marca como conexión de uso medido.

**2. Marcar la red como privada y abrir el puerto**, en una terminal de administrador (clic derecho en el botón de Inicio, *Terminal (Administrador)*). Windows marca como pública toda red nueva, como la Wi-Fi actual de este computador, y en una red pública no deja entrar conexiones:

```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```

```powershell
New-NetFirewallRule -DisplayName "e2echat" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
```

La regla se crea una vez; el perfil privado se marca cada vez que se conecta a una red nueva del hotspot. **Después de la presentación** se retira:

```powershell
Remove-NetFirewallRule -DisplayName "e2echat"
```

**3. La dirección de Eve**, que el teléfono asigna al conectarse y se mira cada vez:

```powershell
Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4
```

**4. Arrancar Eve** en todas las interfaces y pedir a Daniel y a Juan que prueben `Test-NetConnection` con esa dirección y el puerto `8765`.

**El primer ensayo de red es el paso Común 3**, con la sesión real, que los clientes usan desde Santiago 13: los tres en el hotspot, Alice y Bob conversan a través de Eve. Es parte del hito 2. Si falla, se diagnostica en este orden: la dirección, el perfil de red, la regla del cortafuegos y, por último, el aislamiento de clientes del teléfono (algunos hotspots lo activan; se busca en sus ajustes).

## 13. Wireshark

**Instalación**, hecha en el paso Santiago 1: Wireshark 5.0.0 con el instalador de Windows x64 de wireshark.org, con permisos de administrador, y con él **Npcap** 1.89, que es lo que permite capturar. Las casillas opcionales de Npcap quedaron sin marcar: la captura del tráfico de *loopback*, que hace falta para el montaje de un computador, ya no es opcional y viene siempre. Comprobado: `dumpcap -D` lista `Wi-Fi` y *Adapter for loopback traffic capture*, y una captura de prueba en *loopback* funcionó sin terminal de administrador.

**La captura de la demostración**:

1. Interfaz `Wi-Fi`, filtro de captura `tcp port 8765`.
2. Filtro de visualización `websocket`: Wireshark disecciona el WebSocket y muestra el JSON de cada trama.
3. Qué señalar: las direcciones IP de Alice y de Bob, el `ciphertext` en base64, el `header` y los tamaños (sección 8.3 del maestro).
4. *File*, *Save As*: la del segundo ensayo completo (Común 5) quedó en `ensayo\captura.pcapng`, fuera de Git.

**En el montaje de un computador**, la interfaz es la de *loopback* de Npcap (*Adapter for loopback traffic capture*).

## 14. Respaldo: video y montaje de un computador

**Montaje de un computador** (sección 8.4 del maestro): Eve en `127.0.0.1` y los dos clientes en dos ventanas de este mismo computador, con la misma carpeta `state` (cada usuario tiene su archivo). Antes se apartan los registros y los estados y se crea `robado\`, con las órdenes de la sección 17, todas en este computador. El robo es `Copy-Item state\bob.json robado\bob.json`. No se ensayó: en el segundo ensayo completo (Común 5) la red funcionó y no hizo falta.

**Los registros del mejor ensayo**: después de un ensayo completo bueno, la carpeta `logs` se copia a `ensayo`:

```powershell
Copy-Item logs ensayo -Recurse
```

y se lleva también en la memoria USB.

**El video** no se grabó: en el segundo ensayo completo (Común 5) todo funcionó y no hizo falta. El respaldo es el panel en modo de repetición con `ensayo/`.

## 15. README

Se completa en el paso Santiago 17 (lista de verificación de la sección 13 del maestro):

1. Qué es el proyecto, en un párrafo, con enlace a `planes/`.
2. Instalación con `install.ps1`, y su equivalente en macOS y Linux.
3. La red: hotspot, perfil privado, regla del cortafuegos, dirección y `Test-NetConnection`.
4. Cómo se arranca cada parte: Eve, los clientes, el atacante y el panel, con sus opciones.
5. Las opciones de la demostración: `--drop`, `--shuffle`, `--evil swap-bundle`, `--state-dir`, `--follow`, `--comparison` y `--replay`.
6. Cómo se corren las pruebas.

**Criterios fijados en el paso Santiago 17**: además de los seis puntos, el README lleva una sección «Estado», con lo que necesita cada parte mientras falten los módulos de Daniel y de Juan, que se quita cuando todo esté en `main`, y otra «Montaje de un solo computador», el respaldo de la sección 8.4 del maestro. Las órdenes de Windows usan `.venv\Scripts\python -m ...`, y cada bloque de PowerShell tiene una sola orden.


## 16. Tus pasos en orden

Los pasos van en orden, pero sin fechas: puedes hacerlos de seguido, a tu ritmo. Solo obliga a esperar la columna «Necesita antes»: un paso que necesita algo de otro no se cierra hasta que eso está en `main`, y mientras tanto puedes adelantar el siguiente contra el contrato o con `FakeSession`. Los pasos «Común» se hacen entre los tres (sección 9.1 del maestro), y en los ensayos los conduces tú; las entregas que otro espera van en negrita. Lo que ya está en `main` de los pasos adelantados, y lo que falta para cerrar cada uno, está en la sección 9.6 del maestro.

| Paso | Qué haces | Necesita antes | Termina con |
|---|---|---|---|
| Santiago 1 | Comprobaciones del computador; el esqueleto del repositorio, `install.ps1` e invitaciones (sección 3); instalas Wireshark (sección 13) | | **Daniel y Juan pueden clonar** |
| Santiago 2 | `scripts/echo_check.py`; lees X3DH (secciones 3.1 a 3.3 y 4.7), el resumen del doble trinquete (secciones 1 y 2) y la documentación de `websockets` | Santiago 1 | `websockets` 17 comprobado |
| Santiago 3 | Preparas para la sesión de contrato las tablas de las secciones 5.8 y 5.9, el formato del estado, `demo/guion.json` y los puntos de entrada de la sección 5.17 en `raise NotImplementedError` | Santiago 2 | Todo listo para la sesión |
| Común 1 | Sesión de contrato. Como el código llegó antes, la haces solo, con el visto bueno de Daniel y de Juan: repasas la sección 5 del maestro contra el código de `main` y confirmas los puntos que el código añadió (sección 9.6 del maestro). **Hecho el 10 de diciembre de 2026** | Santiago 3 | Contrato confirmado (versión 1) |
| Común 2 | Reunión con el profesor. **Se dio por terminado el 15 de diciembre de 2026** | Común 1 | |
| Santiago 4 | `protocol.py` | `errors.py` (Común 1) | En `main` |
| Santiago 5 | `fake_session.py`; esqueleto de `server.py` (`handler`, despacho, `hello`) | Santiago 4, `encoding.py` (Daniel 3) y `keys.py` (Daniel 4) | `fake_session` en `main` |
| Santiago 6 | `server.py`: `register`, `send`, `deliver`, `ack`, colas y registro; comprobación a mano con dos conexiones; `connected` y `disconnected` | Santiago 5 | |
| Santiago 7 | `server.py`: `fetch_bundle`, `fetch_identity`, `upload_prekeys`, `prekeys_low`, `--drop` y `--shuffle` | Santiago 6 | **`server` en `main`** |
| Santiago 8 | `client.py`: estado, guardado atómico, `connect` con registro, tarea receptora | Santiago 7 y `keys.py` (Daniel 4) | |
| Santiago 9 | `client.py`: `send_text`, `_on_deliver` con R1 a R3, avisos | Santiago 8 | |
| Santiago 10 | `client.py`: consola y órdenes, con `/safety`; reinicio de los dos clientes en un computador | Santiago 9 y `fingerprint.py` (Daniel 6) | **`client` con `FakeSession` en `main`** |
| Común 3 | **Primer ensayo de red** en el hotspot con Daniel y Juan, con la sesión real; cada uno corre `pytest` entero en su portátil. **Hecho el 14 de diciembre de 2026** | Santiago 13 | Con la integración en un proceso (Daniel 8 y Juan 9), el hito 2 |
| Santiago 11 | `dashboard.py`: rutas, SSE, `iter_events`; el esqueleto de la página | Santiago 4 | |
| Santiago 12 | Panel 1, la línea de tiempo, con datos de `FakeSession`; revisas el `session.py` y el `mitm.py` de Daniel | Santiago 11, Daniel 8 y Daniel 9 | |
| Santiago 13 | La sesión real en los clientes; el guion completo en un computador, que Daniel repasa contigo en su paso Daniel 10 | `session.py` (Daniel 8) | **Criptografía real de punta a punta** |
| Santiago 14 | `attacker.py`: `attack()` con el espejo de Juan y la tabla de consola | Santiago 13 y `mirror.py` (Juan 10) | |
| Santiago 15 | `attacker.py`: `follow`, `attack_log.jsonl` y la comparación con `baselines.py`; panel 2 y panel 5 | Santiago 14 y `baselines.py` (Juan 11) | **`attacker` en `main`** |
| Santiago 16 | `--evil swap-bundle` con `FakeIdentity`; panel 6; Wireshark en el computador y en la red; arreglas lo que encuentre `test_server.py` | `mitm.py` (Daniel 9) y `test_server.py` (Juan 13) | **Panel, fase 1, en `main`** |
| Común 4 | Primer ensayo completo en los tres computadores; guardas los registros en `ensayo/`; arreglas lo que encuentren `test_client.py` y `test_integration.py`. **Hecho el 14 de diciembre de 2026, salvo la captura de Wireshark en la red y `ensayo/`, que pasan al segundo ensayo (Común 5)** | Santiago 16 y Juan 14 | |
| Común 5 | Segundo ensayo, con la captura de Wireshark en la red (sección 13) y sus registros en `ensayo/`; ensayo del montaje de un computador; video con el modo de repetición. **Hecho el 15 de diciembre de 2026; el montaje de un computador y el video no hicieron falta** | Común 4 | Respaldo listo |
| Común 6 | **Congelamiento del núcleo**. **Se dio por terminado el 15 de diciembre de 2026** | Común 5 y Juan 15 | Demostración completa con el panel |
| Santiago 17 | Panel, fase 2 (paneles 3 y 4); README completo; desde el 15 de diciembre de 2026, revisas el panel entero en lugar de Daniel 13 y Juan 16. **Hecho el 15 de diciembre de 2026** | Santiago 16 | Panel terminado |
| Santiago 18 | El informe completo, con el documento final, y todas las diapositivas; desde el 15 de diciembre de 2026, en lugar de Daniel 14 y Daniel 15 y Juan 16 y Juan 17. **Hecho el 15 de diciembre de 2026**, con el guion del orador | | Informe y diapositivas |
| Común 7 | Ensayo en el salón si se puede: hotspot, proyector, HDMI. **Se dio por terminado el 15 de diciembre de 2026** | Común 6 | |
| Común 8 | Dos ensayos cronometrados; en el segundo presentas el problema 1. **Se dio por terminado el 15 de diciembre de 2026** | Santiago 17 y Santiago 18 | |
| Común 9 | Entrega y presentación; después, `Remove-NetFirewallRule -DisplayName "e2echat"`. **Se dio por terminado el 15 de diciembre de 2026** | Común 8 | |

## 17. La demostración desde Eve

El guion completo está en la sección 8.2 del maestro. Aquí van **tus órdenes**, todas desde la raíz del repositorio, `C:\Users\surib\Proyectos\e2e_chat`.

**Antes de la presentación**: `install.ps1` y `pytest` en los tres computadores; un ensayo completo con sus registros guardados en `ensayo/`; el adaptador HDMI probado con el proyector.

**Quince minutos antes**:

1. Hotspot encendido y los tres conectados. En la terminal de administrador, el perfil privado (sección 12). Anotas la dirección y se la dices a Daniel y a Juan, que prueban `Test-NetConnection`.
2. Apartas los registros del último ensayo, los de la demostración y los del intermediario, para que las dos escenas empiecen con registros vacíos (Eve los abre para añadir), y creas la carpeta de la copia robada, sin la cual falla el `Copy-Item` del robo:

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "logs", "logs-mitm") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

```powershell
New-Item -ItemType Directory -Force robado
```

3. **Terminal 1, Eve**, perdiendo el séptimo mensaje (A5):

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs\server_log.jsonl --drop 7
```

4. Alice y Bob apartan sus estados del último ensayo, `state` y `state-mitm` (las órdenes están en sus planes), se conectan una vez y salen con `/quit`: quedan registrados con esta Eve. **Nadie envía mensajes de prueba.** Si quedara un `state-mitm` viejo, Alice ya tendría sesión con Bob en la escena del intermediario, no pediría su paquete y Eve no podría suplantarlo.
5. **Terminal 2, el panel**, y el navegador en `http://127.0.0.1:8080` en pantalla completa (F11):

```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs --script demo\guion.json
```

6. Wireshark capturando en `Wi-Fi` con el filtro `tcp port 8765`.

**Durante el guion**:

| Paso | Qué haces |
|---|---|
| 1 a 3 | Narras lo que el panel muestra: la cola, el color de cada turno y A5 marcado como perdido; señalas una trama en Wireshark. |
| 4, el robo | Vas al computador de Bob con la memoria USB, copias `state\bob.json`, vuelves y lo dejas en `robado\bob.json`. En la **terminal 3**, el atacante. |
| 5 a 8 | Narras el panel: el pasado ilegible salvo A5, B3, B4 y A7 leídos en directo, el aviso de que Eve perdió el hilo y la comparación. |
| 9 | Cierras con Ctrl+C las tres terminales y arrancas la escena del intermediario. |

Las órdenes del paso 4, con la letra de la memoria USB que asigne Windows:

```powershell
Copy-Item E:\bob.json robado\bob.json
```

```powershell
.venv\Scripts\python -m e2echat.attacker --state robado\bob.json --log logs\server_log.jsonl --victim bob --peer alice --follow --out logs\attack_log.jsonl --comparison demo\guion.json
```

Las del paso 9: Eve suplantando a Bob, con registros aparte, y el panel sobre ellos (después se recarga el navegador):

```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-mitm\server_log.jsonl --evil swap-bundle --victim bob
```

```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs-mitm --script demo\guion.json
```

Bob se conecta con `--state-dir state-mitm`, después Alice; Alice hace `/chat bob` y escribe «Hola Bob»; el panel 6 lo muestra en claro; los dos hacen `/safety` y leen sus cifras frente a frente.

**Al terminar**: detienes Wireshark; en la terminal de administrador, `Remove-NetFirewallRule -DisplayName "e2echat"`.

**Si algo falla**: la sección 8.4 del maestro; primero el montaje de un computador, después el panel con `--replay ensayo --speed 2`.

## 18. Informe y presentación

**Desde el 15 de diciembre de 2026 escribes el informe completo, armas el documento final y haces todas las diapositivas**, en lugar de Daniel 14 y Daniel 15 y Juan 16 y Juan 17. Lo que debe cubrir cada sección está en la sección 10.1 del maestro, en la sección 15 del plan de Daniel y en la 13 del de Juan.

**Tu sección del informe** (sección 10.1 del maestro), la 6, *Arquitectura e implementación*: los tres computadores y por qué Eve es el servidor; las capas y la regla de que el núcleo no importa nada de las otras; el protocolo de red y los dos registros; las reglas de persistencia R1 a R3 y el guardado atómico; Eve con sus opciones de demostración; el atacante pasivo y el panel con su regla de honestidad.

**Tus bloques de la presentación** (sección 10.3 del maestro): *El problema* (el cartero, los tres problemas y por qué Eve es el servidor) y *Arquitectura* (los tres computadores, las capas, el protocolo, la persistencia y los mensajes desordenados). En la demostración conduces desde la pantalla de Eve. En el ensayo rotado presentas el problema 1 de Daniel.

## 19. Preguntas que te pueden hacer

| Pregunta | Por dónde va la respuesta |
|---|---|
| ¿Por qué el adversario es el servidor? | Es quien ve pasar todo, y es el modelo de amenaza de la propuesta; un tercer portátil en el Wi-Fi no vería el tráfico sin un modo de captura especial. |
| ¿El panel hace trampa? | No: solo dibuja los registros de Eve y el estado robado; el guion va rotulado como algo que Eve no conoce, y el atacante de consola da lo mismo. |
| ¿Qué ve Eve? | La tabla de metadatos de la sección 6.9 del maestro: quién, cuándo, cuánto, las públicas y los cambios de turno. |
| ¿Por qué guardar antes de enviar? | Regla R1: si el estado retrocede, se repite una clave y un nonce de AES-GCM (Proposición 103 de las notas). |
| ¿Qué pasa si Eve se cae? | Eve pierde lo que tiene en memoria: lo que no había entregado se pierde, y el receptor lo ve como mensajes saltados cuando llegan los siguientes. Los clientes se registran de nuevo con la Eve nueva y vacían `seen_msg_ids` y `sent_msg_ids`, porque ella numera desde $1$. Lo que sí se vuelve a entregar es lo que Eve tenía en cola cuando **un cliente** se cae (entrega «al menos una vez»), y el cliente descarta por `msg_id` lo que ya había procesado. |
| ¿Por qué WebSocket y JSON? | Conexión persistente para entregar al instante, y Wireshark lo disecciona sin configuración. |
| ¿Por qué el panel solo en `127.0.0.1`? | Para que nadie en el hotspot pueda abrirlo. |

## 20. Lista de verificación

- [ ] Repositorio `e2e_chat`, público, con Daniel y Juan como colaboradores, y los cuatro planes en `planes/`.
- [ ] `install.ps1` deja listo un computador limpio, y `websockets` 17 quedó comprobado con `echo_check.py`.
- [ ] Eve: una preclave de un solo uso por paquete, entrega «al menos una vez», `--drop` que registra antes de perder, `--shuffle` y `--evil swap-bundle`.
- [ ] Clientes: guardado atómico, reglas R1 a R3, nuevo registro tras reiniciar Eve, aviso de clave saltada y `/safety`.
- [ ] El atacante da la tabla de la sección 6.9 del maestro en consola y en `attack_log.jsonl`.
- [ ] Panel: fase 1 antes del congelamiento del núcleo (Común 6), fase 2 antes de los ensayos cronometrados (Común 8), solo en `127.0.0.1`, legible en el proyector.
- [ ] `test_server.py`, `test_client.py`, `test_integration.py`, `test_attacker.py` y `test_dashboard.py` en verde.
- [ ] Wireshark instalado; la captura del segundo ensayo en `ensayo/`.
- [ ] Registros del mejor ensayo en `ensayo/` y en la memoria USB.
- [ ] README completo.
- [ ] El informe completo y todas las diapositivas.
- [ ] Regla `e2echat` del cortafuegos retirada después de la presentación.
