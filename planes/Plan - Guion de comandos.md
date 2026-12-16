# Guion de comandos (exposición, 10–15 min)

Solo comandos, por personaje y por sistema operativo. Cada uno corre únicamente el bloque de su personaje y de su sistema.

- **Alice**: cliente. **Bob**: cliente (la víctima). **Eve**: servidor, panel y atacante.
- Todos los comandos se corren desde la carpeta raíz del proyecto.
- `IP_EVE` = dirección IP de Eve en la red compartida. `RUTA_USB` = carpeta donde se monta la USB.
- Terminales de Eve: **T1** servidor · **T2** panel · **T3** atacante · **T4** sueltas.
- `Consola:` = se escribe dentro del cliente (igual en Windows y Linux).
- Eve da la señal antes de cada mensaje.

---

## 0. Antes de empezar (ya listo, no se hace en vivo)

### Eve — red y puerto (una sola vez)
**Windows** (administrador):
```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
New-NetFirewallRule -DisplayName "e2echat" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow -Profile Private
(Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4).IPAddress
```
**Linux** (si hay cortafuegos activo, abrir el puerto 8765/tcp):
```bash
ip -4 addr show
```

### Eve — apartar carpetas viejas
**Windows:**
```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($f in "logs","logs-mitm") { if (Test-Path $f) { Rename-Item $f "$f-$hhmm" } }; New-Item -ItemType Directory -Force robado
```
**Linux:**
```bash
bash -c 'for f in logs logs-mitm; do [ -d "$f" ] && mv "$f" "$f-$(date +%H%M)"; done; mkdir -p robado'
```

### Alice y Bob — apartar estados viejos
**Windows:**
```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($f in "state","state-mitm") { if (Test-Path $f) { Rename-Item $f "$f-$hhmm" } }
```
**Linux:**
```bash
bash -c 'for f in state state-mitm; do [ -d "$f" ] && mv "$f" "$f-$(date +%H%M)"; done; true'
```

### Eve — Wireshark (opcional)
Interfaz de la red compartida, filtro de captura `tcp port 8765`. **Empezar a capturar antes de que se conecte nadie.**

### Eve (T1) — servidor que pierde el 7.º mensaje (A5)
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs\server_log.jsonl --drop 7
```
**Linux:**
```bash
.venv/bin/python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs/server_log.jsonl --drop 7
```

### Eve (T2) — panel (abrir `http://127.0.0.1:8080` en el navegador, F11)
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs --script demo\guion.json
```
**Linux:**
```bash
.venv/bin/python -m e2echat.dashboard --logs logs --script demo/guion.json
```

### Alice — registrarse y salir
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765
```
**Linux:**
```bash
.venv/bin/python -m e2echat.client alice --server ws://IP_EVE:8765
```
Consola: `/quit` (sin `/chat` ni mensajes).

### Bob — registrarse y salir
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://IP_EVE:8765
```
**Linux:**
```bash
.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765
```
Consola: `/quit` (sin `/chat` ni mensajes).

### Bob — USB conectada
**Linux:** `lsblk -o NAME,SIZE,TRAN,MOUNTPOINTS` (la USB es la de `TRAN = usb`).
**Windows:** la USB aparece con una letra en *Este equipo*.

---

## 1. El guion

### Textos (copiar exactos, en este orden; cada uno espera a que llegue el anterior)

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
| — | **ROBO** | (paso 4) |
| B3 | Bob | Me llegó la clave, pero me falta un mensaje. |
| B4 | Bob | ¿Me lo repites? |
| A7 | Alice | La reunión es el jueves a las 3. |
| B5 | Bob | Perfecto, allá nos vemos. |
| A8 | Alice | No se lo cuentes a nadie. |
| B6 | Bob | Descuida, ya nadie más puede leer esto. |

### Paso 1 · Alice — A1, A2, A3 (Bob desconectado)
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765
```
**Linux:**
```bash
.venv/bin/python -m e2echat.client alice --server ws://IP_EVE:8765
```
Consola: `/chat bob` → A1, A2, A3.
✔ Panel: 3 tarjetas «en cola».

### Paso 2 · Bob — entra, B1, B2
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://IP_EVE:8765
```
**Linux:**
```bash
.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765
```
Consola: `/chat alice` → B1 → (esperar que Alice lo reciba) → B2.
✔ Le llegan A1–A3.

### Paso 3 · Alice — A4, A5, A6
**Windows y Linux:** misma consola abierta, escribir A4, A5, A6.
✔ Bob ve A4 y A6 y «falta 1 mensaje». Panel: A5 «perdido».

### Paso 4 · EL ROBO (nadie escribe; el cliente de Bob sigue abierto)

**Bob — copiar su estado a la USB (T2)**
**Windows:**
```powershell
Copy-Item state\bob.json E:\bob.json
```
(`E:` = letra de la USB.)
**Linux:**
```bash
udisksctl mount -b /dev/sdX
cp state/bob.json RUTA_USB/bob.json && sync
udisksctl unmount -b /dev/sdX
```
(`mount` solo si `MOUNTPOINTS` salía vacío; `/dev/sdX` y `RUTA_USB` salen de `lsblk`.)

**Eve — copiar el estado robado (T4)**
**Windows:**
```powershell
Copy-Item E:\bob.json robado\bob.json
```
**Linux:**
```bash
cp RUTA_USB/bob.json robado/bob.json
```

**Eve — atacante (T3)**
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.attacker --state robado\bob.json --log logs\server_log.jsonl --victim bob --peer alice --follow --out logs\attack_log.jsonl --comparison demo\guion.json
```
**Linux:**
```bash
.venv/bin/python -m e2echat.attacker --state robado/bob.json --log logs/server_log.jsonl --victim bob --peer alice --follow --out logs/attack_log.jsonl --comparison demo/guion.json
```
✔ «había procesado hasta el mensaje 8» · A5 **legible**, el resto ilegible.

### Paso 5 · Eve lee en directo
Bob: B3 → B4 · Alice: A7 (en sus consolas abiertas).
✔ T3: B3, B4 y A7 **legibles**.

### Paso 6 · Curación
Bob: B5 · Alice: A8 · Bob: B6.
✔ T3: B5, A8 y B6 **ilegibles**. Panel: «Eve perdió el hilo».

### Paso 7 · Comparación — Eve
Panel: teclas `2`, `3`, `4`.

### Paso 8 · Números de seguridad — Alice y Bob
Consola Alice: `/safety bob` · Consola Bob: `/safety alice`
✔ Las cifras **coinciden** (leerlas en voz alta). Luego `/quit` los dos.

### Paso 9 · Wireshark — Eve
Filtro de visualización `websocket` → ningún texto en claro. Detener la captura.

---

## 2. El intermediario

### Paso 10 · Eve — suplanta a Bob
Ctrl+C en T3, T1 y T2, y arrancar:

**Windows (T1):**
```powershell
.venv\Scripts\python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-mitm\server_log.jsonl --evil swap-bundle --victim bob
```
**Windows (T2):**
```powershell
.venv\Scripts\python -m e2echat.dashboard --logs logs-mitm --script demo\guion.json
```
**Linux (T1):**
```bash
.venv/bin/python -m e2echat.server --host 0.0.0.0 --port 8765 --log logs-mitm/server_log.jsonl --evil swap-bundle --victim bob
```
**Linux (T2):**
```bash
.venv/bin/python -m e2echat.dashboard --logs logs-mitm --script demo/guion.json
```
Recargar el navegador (F5).

### Paso 11 · Bob — entra primero
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://IP_EVE:8765 --state-dir state-mitm
```
**Linux:**
```bash
.venv/bin/python -m e2echat.client bob --server ws://IP_EVE:8765 --state-dir state-mitm
```

### Paso 12 · Alice — escribe
**Windows:**
```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://IP_EVE:8765 --state-dir state-mitm
```
**Linux:**
```bash
.venv/bin/python -m e2echat.client alice --server ws://IP_EVE:8765 --state-dir state-mitm
```
Consola: `/chat bob` → `Hola Bob`
✔ Panel 6: «Hola Bob» en claro. **A Bob no le llega nada.**

### Paso 13 · Números de seguridad — Alice y Bob
Consola Alice: `/safety bob` · Consola Bob: `/safety alice`
✔ **No coinciden.** `/quit` los dos; Eve: Ctrl+C en T1 y T2.

---

## Si falla

| Síntoma | Qué hacer |
|---|---|
| `Se perdió la conexión con Eve.` | `/quit` y la misma orden de entrada |
| `Elige primero un contacto` | Consola: `/chat bob` o `/chat alice` |
| A5 no sale «perdido» o el atacante no dice «mensaje 8» | Se envió un mensaje de más: cerrar todo y repetir desde la sección 0 |
| `is not a version 2 state` | Apartar `state` (sección 0) y volver a entrar |
| `No se pudo abrir el puerto 8080` | Ctrl+C en el otro panel |
| No aparece «Hola Bob» en el intermediario | Apartar `state-mitm` y `logs-mitm` y repetir la sección 2 |
