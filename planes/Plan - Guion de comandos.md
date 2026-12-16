# Guion de comandos: prueba con los tres computadores

Versión corta de `Plan - Prueba.md`: solo quién corre qué, en qué terminal y qué se tiene que ver. Las explicaciones están allá.

## Quién es quién

| PC | Personaje | Quién | Carpeta |
|---|---|---|---|
| 1 | Alice | Daniel | `C:\e2e_chat` |
| 2 | Bob (víctima) | Juan | `~/Universidad/Criptografia/Proyecto/e2e_chat` (Linux) |
| 3 | Eve | Santiago | `C:\Users\surib\Proyectos\e2e_chat` |

- **Santiago dirige** y da la señal antes de cada mensaje.
- `IP_EVE` = la dirección que Santiago dice en el paso 4.
- Terminales: Eve **T1** servidor · **T2** panel · **T3** atacante · **T4** sueltas · **Adm** administrador. Alice **T1** cliente. Bob **T1** cliente · **T2** robo.
- Cada terminal nueva empieza con `cd` a la carpeta de su PC.
- `Consola:` = se escribe dentro del cliente (igual en Windows y Linux).

---

## A. Antes de juntarse (con internet)

### Paso 1 · Los tres — traer `main`
Windows: `git switch main; git pull; git log -1 --oneline`
Linux:   `git switch main; and git pull; and git log -1 --oneline`
✔ El mismo commit en los tres.

### Paso 2 · Los tres — pruebas
Windows: `.venv\Scripts\python -m pytest -q`
Linux:   `.venv/bin/python -m pytest -q`
✔ `638 passed`. Si no existe `.venv`: Windows `powershell -ExecutionPolicy Bypass -File scripts\install.ps1` · Linux `uv venv --python 3.12 .venv; and uv pip install -r requirements.txt`

### Paso 3 · Santiago (Eve) — puertos libres
Windows: `Get-NetTCPConnection -State Listen -LocalPort 8765, 8080 -ErrorAction SilentlyContinue`
✔ No escribe nada.

## B. La red (los tres en el hotspot)

### Paso 4 · Santiago (Eve, Adm) — red privada, puerto y dirección
```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
Get-NetFirewallRule -DisplayName "e2echat"
New-NetFirewallRule -DisplayName "e2echat" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
(Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4).IPAddress
```
✔ La 3.ª orden solo si la 2.ª dice «No se encontraron objetos». Santiago dice la IP en voz alta → `IP_EVE`.

## C. Calentamiento (Común 3)

### Paso 5 · Los tres — apartar carpetas viejas
Eve (Windows): `$hhmm = Get-Date -Format "HHmm"; foreach ($f in "logs","logs-mitm","logs-red") { if (Test-Path $f) { Rename-Item $f "$f-$hhmm" } }`
Alice (Windows): `$hhmm = Get-Date -Format "HHmm"; foreach ($f in "state","state-mitm","state-red") { if (Test-Path $f) { Rename-Item $f "$f-$hhmm" } }`
Bob (Linux): `bash -c 'for f in state state-mitm state-red; do [ -d "$f" ] && mv "$f" "$f-$(date +%H%M)"; done; true'`

### Paso 6 · Santiago (Eve, T1) — arrancar Eve
Windows: `.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-red\server_log.jsonl`
✔ `Eve escucha en ws://0.0.0.0:8765`. Si sale el aviso del cortafuegos: *Redes privadas* → *Permitir* (nunca *Cancelar*).

### Paso 7 · Santiago — Wireshark
Interfaz `Wi-Fi`, filtro de captura `tcp port 8765`, capturar **antes** de que se conecte nadie.

### Paso 8 · Daniel y Juan — ¿llegan a Eve?
Windows: `Test-NetConnection IP_EVE -Port 8765`
Linux:   `ncat -vz IP_EVE 8765`
✔ Windows `TcpTestSucceeded : True` · Linux `Connected to IP_EVE:8765`.

### Paso 9 · Juan (Bob, T1) — registrarse y salir
Linux:   `.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765 --state-dir state-red`
Windows: `.venv\Scripts\python -m e2echat.client bob --server ws://IP_EVE:8765 --state-dir state-red`
Consola: `/quit`
✔ `Conectado a Eve como bob.` y luego `Estado guardado.`

### Paso 10 · Daniel (Alice, T1) — escribir con Bob desconectado
Windows: `.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765 --state-dir state-red`
Linux:   `.venv/bin/python -m e2echat.client alice --server ws://IP_EVE:8765 --state-dir state-red`
Consola: `/chat bob` y 2 mensajes cualesquiera.
✔ `Hablas con bob.`

### Paso 11 · Juan (Bob, T1) — volver y responder
La misma orden del paso 9.
Consola: `/chat alice` y responder. Conversan unos turnos.
✔ A Bob le aparecen los mensajes de Alice (`alice: ...`) al conectarse.

### Paso 12 · Daniel y Juan — números de seguridad
Consola Alice: `/safety bob` · Consola Bob: `/safety alice` · los dos: `/state`
✔ Las 12 cifras **coinciden** (se leen en voz alta).

### Paso 13 · Los tres — reinicios
1. Alice y Bob: `/quit`, la misma orden de entrada, `/chat ...` y un mensaje cada uno. ✔ Llega sin aviso.
2. Santiago (T1): Ctrl+C y la orden del paso 6 otra vez. Alice y Bob: `/quit`, entrar, `/chat ...`, un mensaje. ✔ Funciona igual.

### Paso 14 · Los tres — cerrar el calentamiento
Alice y Bob: `/quit` · Santiago: Ctrl+C en T1. Wireshark: filtro `websocket` → ningún texto en claro; detener sin guardar.

## D. El guion completo (Común 4)

### Paso 15 · Santiago (Eve, T4) — preparar carpetas
Windows: `$hhmm = Get-Date -Format "HHmm"; foreach ($f in "logs","logs-mitm") { if (Test-Path $f) { Rename-Item $f "$f-$hhmm" } }; New-Item -ItemType Directory -Force robado`

### Paso 16 · Daniel y Juan — apartar estados
Windows: `$hhmm = Get-Date -Format "HHmm"; foreach ($f in "state","state-mitm") { if (Test-Path $f) { Rename-Item $f "$f-$hhmm" } }`
Linux:   `bash -c 'for f in state state-mitm; do [ -d "$f" ] && mv "$f" "$f-$(date +%H%M)"; done; true'`

### Paso 17 · Santiago (Eve, T1) — Eve que pierde el 7.º mensaje
Windows: `.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs\server_log.jsonl --drop 7`
✔ `Pierde los mensajes: 7`

### Paso 18 · Juan, después Daniel — registrarse y salir (sin `--state-dir`)
Bob (Linux):     `.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765`
Alice (Windows): `.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765`
Consola: solo `/quit`. **Nada de `/chat` ni mensajes de prueba.**

### Paso 19 · Santiago (Eve, T2) — panel
Windows: `.venv\Scripts\python -m e2echat.dashboard --logs logs --script demo\guion.json`
✔ `Panel en http://127.0.0.1:8080` → abrirlo en el navegador, F11.

### Paso 20 · Santiago — Wireshark nuevo
`Wi-Fi`, filtro `tcp port 8765`, capturar antes de que nadie se conecte.

### Paso 21 · Daniel y Juan — tener el guion a mano
Windows: `notepad demo\guion.json`
Linux:   `xdg-open demo/guion.json`

### Textos del guion (en este orden; cada uno espera a que llegue el anterior)

| # | Quién | Texto |
|---|---|---|
| A1 | Alice | Hola Bob, te escribo aunque estés desconectado. |
| A2 | Alice | Cuando te conectes, avísame. |
| A3 | Alice | Tengo noticias del proyecto. |
| B1 | Bob | Hola Alice, ya me conecté. |
| B2 | Bob | ¿Qué noticias? |
| A4 | Alice | La clave del casillero es 4721. |
| A5 | Alice | Y la reunión es el jueves a las 3. |
| A6 | Alice | ¿Te llegó todo? |
| — | **ROBO** | (paso 25) |
| B3 | Bob | Me llegó la clave, pero me falta un mensaje. |
| B4 | Bob | ¿Me lo repites? |
| A7 | Alice | La reunión es el jueves a las 3. |
| B5 | Bob | Perfecto, allá nos vemos. |
| A8 | Alice | No se lo cuentes a nadie. |
| B6 | Bob | Descuida, ya nadie más puede leer esto. |

### Paso 22 · Daniel (Alice, T1) — A1, A2, A3
Windows: `.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765`
Consola: `/chat bob` → A1, A2, A3.
✔ Panel: 3 tarjetas «en cola».

### Paso 23 · Juan (Bob, T1) — B1, B2
Linux: `.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765`
Consola: `/chat alice` → B1 → (espera que Alice lo reciba) → B2.
✔ Llegan A1–A3. Panel: A1–A3 «entregado».

### Paso 24 · Daniel (Alice) — A4, A5, A6
Consola: A4, A5, A6.
✔ Bob ve A4 y A6 y `Aviso: falta 1 mensaje de alice; su clave queda guardada.` Panel: A5 «perdido».

### Paso 25 · Juan (Bob, T2) — EL ROBO (nadie escribe; el cliente de Bob sigue abierto)
Linux:
```fish
lsblk -o NAME,SIZE,TRAN,MOUNTPOINTS          # la USB es la de TRAN = usb; en el portátil de Juan: sda, sin partición
udisksctl mount -b /dev/sda                  # solo si MOUNTPOINTS sale vacío; si ya está montada, saltar
set USB /run/media/juanmipaez/8224-E6DE      # la ruta de MOUNTPOINTS
cp state/bob.json $USB/bob.json; and sync
udisksctl unmount -b /dev/sda
```
Windows (si Bob fuera Windows): `Copy-Item state\bob.json E:\bob.json`

### Paso 26 · Santiago (Eve, T4) — dejar la copia en `robado`
Windows: `Copy-Item E:\bob.json robado\bob.json` (la letra, en *Este equipo*)

### Paso 27 · Santiago (Eve, T3) — atacante
Windows: `.venv\Scripts\python -m e2echat.attacker --state robado\bob.json --log logs\server_log.jsonl --victim bob --peer alice --follow --out logs\attack_log.jsonl --comparison demo\guion.json`
✔ **`Estado robado de bob: había procesado hasta el mensaje 8.`** · filas 1–6 y 8 ilegibles · fila 7 (A5) **legible**, «clave saltada». El panel pasa a «2. Robo».

### Paso 28 · Juan y Daniel — Eve lee en directo
Bob: B3 → B4 · Alice: A7
✔ T3: B3 y B4 legibles «cadena de envío robada»; A7 legible «Diffie-Hellman con la clave de trinquete robada».

### Paso 29 · Juan y Daniel — curación
Bob: B5 · Alice: A8 · Bob: B6
✔ T3: B5, A8, B6 **ilegibles** «par de trinquete generado después del robo». Panel: «Eve perdió el hilo».

### Paso 30 · Santiago — comparación en el panel
Teclas `2`, `3`, `4`.
✔ Panel 5: clave fija lee todo · trinquete simétrico lee A5, B3, B4, A7, B5, A8, B6 · doble trinquete lee solo A5, B3, B4, A7.

### Paso 31 · Daniel y Juan — números de seguridad y salir
Consola Alice: `/safety bob` · Bob: `/safety alice` → ✔ **coinciden** · los dos: `/quit`

### Paso 32 · Santiago — detener y guardar el ensayo
Ctrl+C en T3, T1 y T2. En T4:
Windows: `if (Test-Path ensayo) { "ensayo ya existe" } else { Copy-Item logs ensayo -Recurse }`

## E. El intermediario

### Paso 33 · Santiago (Eve, T1 y T2) — Eve suplanta a Bob
Windows T1: `.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-mitm\server_log.jsonl --evil swap-bundle --victim bob`
Windows T2: `.venv\Scripts\python -m e2echat.dashboard --logs logs-mitm --script demo\guion.json` → F5 en el navegador
✔ `Suplanta a bob (swap-bundle).`

### Paso 34 · Juan (Bob, T1) — entra primero
Linux: `.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765 --state-dir state-mitm`

### Paso 35 · Daniel (Alice, T1) — escribe
Windows: `.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765 --state-dir state-mitm`
Consola: `/chat bob` → `Hola Bob`
✔ Panel 6: «Hola Bob» en claro. **A Bob no le llega nada.**

### Paso 36 · Daniel y Juan — números de seguridad
Consola Alice: `/safety bob` · Bob: `/safety alice`
✔ **No coinciden.** Luego `/quit` los dos; Santiago Ctrl+C en T1 y T2.

## F. Cierre

### Paso 37 · Santiago — Wireshark
Filtro `websocket`, ningún texto en claro → *Guardar como* `ensayo\captura.pcapng`.

### Paso 38 · Santiago (T2) — repetición
Windows: `.venv\Scripts\python -m e2echat.dashboard --replay ensayo --speed 4` → F5 → pasa entero → Ctrl+C.

### Paso 39 · Los tres — nada para Git
Windows y Linux: `git status --short`
✔ No aparece `state*`, `logs*`, `robado` ni `ensayo`.

---

## Si falla

| Síntoma | Qué correr |
|---|---|
| `TcpTestSucceeded : False` / `ncat` no conecta | Eve con `--host 0.0.0.0`; repetir el paso 4; buscar bloqueo de Python (fila siguiente); aislamiento de clientes en el hotspot |
| Se canceló el aviso del cortafuegos | Eve (Adm): `Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True \| Where-Object DisplayName -like "*python*" \| Remove-NetFirewallRule` |
| `is not a version 2 state` | Paso 16 (apartar estados) y volver a entrar |
| `Se perdió la conexión con Eve.` | `/quit` y la misma orden de entrada |
| `Elige primero un contacto` | Consola: `/chat bob` o `/chat alice` |
| A5 no es el «perdido», o el atacante no dice «mensaje 8» | Se envió un mensaje de más: cerrar todo y repetir desde el paso 15 |
| `No se pudo abrir el puerto 8080` | Ctrl+C en el otro panel |
| La USB no aparece en `lsblk` (Linux) | Sacarla y volver a meterla; `lsblk` otra vez; si `udisksctl` pide contraseña, es la de Juan |
| En el paso 35 no aparece «Hola Bob» | Repetir el paso 16 con `state-mitm` y, en Eve, apartar `logs-mitm`; repetir desde el 33 |
