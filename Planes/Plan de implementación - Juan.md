# Plan de implementación - Juan

Plan personal de Juan para el chat cifrado de extremo a extremo tipo Signal. Le corresponden **el doble trinquete y las pruebas**: el sobre de cada mensaje, el trinquete con los mensajes desordenados, el espejo con que Eve repite la recepción de Bob sobre su estado robado, la comparación con la clave fija y con el trinquete solo simétrico, y **todas las pruebas del proyecto**. En la demostración es **Bob**, la víctima, en su propio portátil.

Este plan desarrolla, para Juan, el [Plan de implementación - Maestro](<Plan de implementación - Maestro.md>). El maestro fija el diseño y, sobre todo, el **contrato entre módulos** (su sección 5): los nombres, los argumentos y los formatos que aquí se usan salen de allí. Si este plan y el contrato no coinciden, manda el contrato, y la diferencia se corrige en los dos. Los planes de los otros dos son [Plan de implementación - Daniel](<Plan de implementación - Daniel.md>) y [Plan de implementación - Santiago](<Plan de implementación - Santiago.md>).

Escrito el 5 de diciembre de 2026, con pasos numerados en lugar de un calendario, y adaptado el 6 de diciembre al repositorio `e2e_chat`. La tabla de resultados del atacante se comprobó el 5 de diciembre con una implementación mínima de la especificación, y los vectores de prueba, con Python 3.12.10 y `cryptography` 50.0.2, en el computador de Eve.

## Índice

1. Tu papel en el equipo
2. Preparación de tu computador
3. Tus archivos y en qué paso los entregas
4. Lo que recibes de los demás
5. `envelope.py`
6. `ratchet.py`
7. `mirror.py`
8. `baselines.py`
9. Las pruebas: reglas comunes
10. Catálogo de pruebas
11. Tus pasos en orden
12. Tu papel en la demostración: Bob
13. Informe y presentación
14. Preguntas que te pueden hacer
15. Lista de verificación

## 1. Tu papel en el equipo

**Lo que construyes.**

| Archivo | Para qué sirve |
|---|---|
| `envelope.py` | El encabezado de $40$ bytes, la concatenación con los datos asociados y el cifrado autenticado de cada mensaje. |
| `ratchet.py` | El doble trinquete completo: las dos cadenas simétricas, el trinquete de Diffie-Hellman, las claves saltadas con sus topes y el descifrado transaccional. |
| `mirror.py` | La lógica con que Eve, con el estado robado de Bob, intenta leer cada mensaje grabado y dice por qué lo lee o no. |
| `baselines.py` | Las dos sesiones de comparación (clave fija y trinquete solo simétrico) y la simulación del guion con las tres columnas. |
| `tests/` | **Todas las pruebas**: de tus módulos, de los de Daniel y de los de Santiago. |

**Las pruebas son tuyas** (sección 7 del maestro). Las escribes a partir del contrato, **casi siempre antes que el código que prueban**, en el orden de la sección 11: así Daniel y Santiago saben cuándo han terminado. También revisas cualquier prueba que otro agregue. Si alguien cree que una prueba pide algo distinto del contrato, lo hablan antes de cambiar el código o la prueba; si el contrato estaba mal, se corrige en el plan maestro.

**Revisión cruzada.** Daniel revisa tus *pull requests* del trinquete, el espejo y la comparación; las pruebas las revisa el dueño del módulo que prueban. Tú revisas los de Santiago sobre Eve, los clientes y el atacante; el panel 3, que dibuja tus cadenas, lo revisa Santiago desde el 15 de diciembre de 2026 (Santiago 17).

**Por qué tu parte es el centro.** Las dos propiedades que la presentación tiene que demostrar, el secreto hacia adelante y la seguridad poscompromiso, salen del trinquete, y la tabla del atacante que se proyecta sale de tu espejo.

## 2. Preparación de tu computador

Es el paso Juan 1. Necesitas Python 3.12, Git y una cuenta de GitHub.

**1. Python 3.12.** En una terminal:

```powershell
python --version
```

Tiene que decir `Python 3.12.x`. Si no, se instala desde python.org la última 3.12 para Windows, marcando *Add python.exe to PATH*, y se abre una terminal nueva.

**2. Git y tu identidad.**

```powershell
git config --global user.name "Juan ..."
```

```powershell
git config --global user.email "tu-correo@..."
```

**3. El repositorio.** Es `e2e_chat`, público en GitHub, y lo creó Santiago. Le pasas tu usuario de GitHub para que te invite como colaborador: como el repositorio es público, cualquiera puede clonarlo, pero solo los colaboradores pueden subir ramas. Aceptas la invitación desde el correo o desde github.com y clonas en una ruta corta, sin espacios ni tildes:

```powershell
git clone https://github.com/sauribee/e2e_chat.git C:\e2e_chat
```

Dentro del repositorio, el paquete de Python se llama `e2echat` y los cuatro planes están en la carpeta `Planes/`.

**4. El entorno de Python**, desde la carpeta del repositorio:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

Crea `.venv`, instala las dependencias y corre las pruebas. Desde entonces todo se corre con el Python del entorno, sin activarlo:

```powershell
.venv\Scripts\python -m pytest -q
```

**Si tu portátil es macOS o Linux**: `python3.12 -m venv .venv`, `.venv/bin/pip install -r requirements.txt` y `.venv/bin/python -m pytest -q`.

**5. Ramas.** Una por entrega, con tu nombre delante: `juan/tests-base`, `juan/envelope`, `juan/ratchet`, `juan/delivery`, `juan/mirror`, `juan/baselines`, `juan/tests-security`, `juan/tests-eve`. El ciclo es el de siempre: `git switch main`, `git pull`, `git switch -c juan/ratchet`, commits en español con la forma `tipo: descripción` (`test: vectores RFC de las primitivas`, `feat: claves saltadas con tope por sesión`), `git push -u origin juan/ratchet` y *pull request* hacia `main`. Antes de pedir revisión: `.venv\Scripts\python -m pytest -q` y `.venv\Scripts\python -m ruff check .`.

**6. Lecturas (paso Juan 2).**

- La especificación del doble trinquete, signal.org/docs/specifications/doubleratchet/: secciones 1 a 3 enteras (cadenas KDF, trinquete simétrico, trinquete de Diffie-Hellman, mensajes desordenados y el código de la sección 3.5), la 7.2 (algoritmos recomendados) y la 8 (seguridad, de 8.1 a 8.5). Las secciones 4 a 6 (cifrado de encabezados, trinquete poscuántico y triple trinquete) no se usan.
- De X3DH, las secciones 2 y 3, para poder probar el módulo de Daniel.
- De las notas del curso: §2.4, Definición 28 (resistencia al retroceso y a la predicción), que es la conexión clave de la propuesta; §11.3, Observación 260; §7.3, Definición 70 y Observación 168 (HMAC); §8.3, Proposiciones 102 y 103 (AES-GCM y el nonce repetido).

## 3. Tus archivos y en qué paso los entregas

| Archivo | En `main` al terminar el paso | Lo necesita | Contrato |
|---|---|---|---|
| `conftest.py`, `test_primitives.py`, `test_encoding.py` | **Juan 3** | Daniel, para cerrar las primitivas (Daniel 3) | Maestro, 5.1 |
| `envelope.py` y `test_envelope.py` | **Juan 4** | Daniel (`Header` en la sesión, Daniel 7) y tu trinquete | Maestro, 5.5 |
| `test_keys.py`, `test_x3dh.py`, `test_fingerprint.py` | **Juan 5** | Daniel, para el llavero, X3DH y los números (Daniel 4 a Daniel 6) | Maestro, 5.3, 5.4 y 5.7 |
| `ratchet.py`, con sus pruebas básicas | **Juan 6** | Daniel, para `session.py` (Daniel 7) | Maestro, 5.5 |
| `test_ratchet.py` completo | Juan 7 | | |
| `test_ratchet_delivery.py` | Juan 8 | | Maestro, 7.3 |
| `test_session.py` | Juan 9, con Daniel | Daniel (Daniel 8) | Maestro, 5.6 |
| `mirror.py` y `test_mirror.py` | **Juan 10** | Santiago, para el atacante (Santiago 14) | Maestro, 5.13 |
| `baselines.py` y `test_baselines.py` | **Juan 11** | Santiago, para la comparación del panel (Santiago 15) | Maestro, 5.14 |
| `test_security.py` y `test_mitm.py` | Juan 12 | Daniel, para cerrar el intermediario (Daniel 12) | Maestro, 7.4 |
| `test_server.py` | **Juan 13** | Santiago, para cerrar Eve (Santiago 16) | Maestro, 5.8, 5.9 y 5.17 |
| `test_client.py` y `test_integration.py` | Juan 14 | Santiago | Maestro, 6.8 y 7.5 |
| `test_attacker.py` y `test_dashboard.py` | Juan 15 | Santiago | Maestro, 5.17 |

Los pasos en negrita son **entregas que otro espera** (sección 9.3 del maestro): cuando una esté en `main`, avisas en el grupo, y si ves que se va a demorar, avisas a quien la espera.

## 4. Lo que recibes de los demás

| Paso | De quién | Qué | Lo necesitas para |
|---|---|---|---|
| Santiago 1 | Santiago | El repositorio con `pyproject.toml` (ya configurado para `pytest-asyncio`) e `install.ps1` | Empezar (Juan 1) |
| Daniel 3 | Daniel | `primitives.py` y `encoding.py`, que tu sobre y tu trinquete usan | El sobre y el trinquete (Juan 4 y Juan 6) |
| Daniel 4 | Daniel | `keys.py` | Correr tus pruebas de X3DH (Juan 5) |
| Daniel 5 y Daniel 6 | Daniel | `x3dh.py` y `fingerprint.py` | Las pruebas de la sesión (Juan 9) |
| Daniel 8 | Daniel | `session.py` | El espejo y la comparación (Juan 10 y Juan 11) |
| Daniel 9 | Daniel | `mitm.py` | `test_mitm.py` (Juan 12) |
| Santiago 4 a Santiago 17 | Santiago | `protocol.py`, `server.py`, `client.py` con la sesión real, `attacker.py` y el panel; todo ya está en `main`, y el atacante ya se comprobó con tu espejo y tu comparación (sección 9.6 del maestro) | Sus pruebas (Juan 13 a Juan 15) y la revisión del panel 3 (Juan 16) |

Hasta que llegue el paso Daniel 3 puedes escribir `envelope.py` contra el contrato de las primitivas; si te urge correrlo antes, usa la rama de Daniel.

## 5. `envelope.py`

Las firmas están en la sección 5.5 del maestro; el diseño, en su sección 6.5.

| Función | Implementación |
|---|---|
| `HEADER_LEN = 40` | |
| `Header.to_bytes()` | `self.dh + u32(self.pn) + u32(self.n)`; `EncodingError` si `dh` no tiene $32$ bytes. |
| `Header.from_bytes(data)` | `EncodingError` si `len(data) != 40`; si no, `Header(data[:32], read_u32(data, 32), read_u32(data, 36))`. |
| `concat(ad, header)` | `u16(len(ad)) + ad + header.to_bytes()`. El prefijo de longitud hace que a cada cadena le corresponda un único par (sección 3.1 del doble trinquete). |
| `message_keys(mk)` | `okm = hkdf_sha256(mk, bytes(32), b"E2EChat_MessageKeys", 44)`; devuelve `(okm[:32], okm[32:])`: clave AES de $32$ bytes y nonce de $12$ (desviación D3). |
| `seal(mk, plaintext, associated)` | `key, nonce = message_keys(mk)` y `aead_encrypt(key, nonce, plaintext, associated)`. |
| `open_sealed(mk, ciphertext, associated)` | Lo mismo con `aead_decrypt`; la `DecryptionError` sube. |

`Header` es una `@dataclass(frozen=True)`, de modo que dos encabezados con los mismos campos son iguales y se pueden usar como clave de diccionario.

## 6. `ratchet.py`

El diseño completo está en la sección 6.3 del maestro, con el código de `encrypt`, `decrypt`, `_dh_ratchet` y `_skip_message_keys`, y las firmas, en su sección 5.5. Aquí va lo que el maestro deja a tu cargo.

**Las funciones de derivación**, con su orden, que es el error clásico:

- `kdf_rk(rk, dh_out)`: `okm = hkdf_sha256(dh_out, rk, b"E2EChat_Ratchet", 64)` y devuelve `(okm[:32], okm[32:])`. **La clave raíz es la sal y la salida de Diffie-Hellman el material.**
- `kdf_ck(ck)`: devuelve `(hmac_sha256(ck, b"\x02"), hmac_sha256(ck, b"\x01"))`, es decir, **(cadena siguiente, clave de mensaje)**, en ese orden, el de las firmas del contrato.

**Estado de `DoubleRatchet`**, los campos de la tabla de la sección 6.3 del maestro y dos más:

| Atributo | Tipo | Contenido |
|---|---|---|
| `DHs` | `X25519PrivateKey` | Par propio vigente. |
| `DHr` | `bytes` o `None` | Pública de trinquete del otro. |
| `RK` | `bytes` | Clave raíz. |
| `CKs`, `CKr` | `bytes` o `None` | Cadenas de envío y de recepción. |
| `Ns`, `Nr`, `PN` | `int` | Contadores. |
| `MKSKIPPED` | `dict[tuple[bytes, int], tuple[bytes, int]]` | De $(DH_r, N)$ a la clave saltada y el paso en que se guardó. |
| `dh_steps` | `int` | Pasos de Diffie-Hellman de recepción hechos; sirve para la edad de las claves saltadas. |

**Inicialización** (sección 3.3 de la especificación):

- `init_alice(sk, bob_ratchet_public)`: `DHs = generate_dh()`, `DHr = bob_ratchet_public`, `RK, CKs = kdf_rk(sk, dh(DHs, DHr))`, `CKr = None` y contadores a cero.
- `init_bob(sk, bob_ratchet_pair)`: `DHs = bob_ratchet_pair` (la preclave firmada), `DHr = None`, `RK = sk`, las dos cadenas en `None` y contadores a cero.

**`encrypt`**: el código de la sección 6.3 del maestro. Si `CKs` es `None` (Bob antes de recibir el primer mensaje), lanza `ProtocolError`.

**`decrypt_explained(header, ciphertext, ad)`**: el `decrypt` de la sección 6.3 del maestro, que además devuelve **por qué camino** obtuvo la clave:

| Camino | Cuándo |
|---|---|
| `"skipped"` | La clave estaba en `MKSKIPPED`. |
| `"current_chain"` | `header.dh` es la `DHr` vigente: se avanzó la cadena de recepción. |
| `"new_chain"` | `header.dh` es nueva: hubo paso de Diffie-Hellman. |

`decrypt(header, ciphertext, ad)` es `self.decrypt_explained(...)[0]`. Los dos son **transaccionales**: todo se calcula sobre `work = self._copy()`, y solo si `open_sealed` tiene éxito se llama a `self._commit(work)`. Ante cualquier excepción, el estado queda idéntico.

**`_skipped_key(header)`**: `pop` de `(header.dh, header.n)` en `MKSKIPPED`; como se hace sobre la copia, la clave solo desaparece de verdad si el descifrado tiene éxito.

**`_skip_message_keys(until)`**, con los dos topes y la edad:

1. Si `until - self.Nr > MAX_SKIP`, lanza `TooManySkippedError` (tope por cadena).
2. Si `len(self.MKSKIPPED) + (until - self.Nr) > MAX_SKIPPED_TOTAL`, lanza `TooManySkippedError` (tope por sesión).
3. Si hay cadena de recepción, avanza guardando cada clave como `MKSKIPPED[(self.DHr, self.Nr)] = (mk, self.dh_steps)`.

**`_dh_ratchet(header)`**: el de la sección 6.3 del maestro, y al final `self.dh_steps += 1` y la purga: se borran las entradas con `self.dh_steps - step >= MAX_CHAIN_AGE`. Una clave saltada sobrevive así a cuatro pasos de Diffie-Hellman y muere en el quinto (sección 8.4 de la especificación).

**`_copy()` y `_commit(work)`**: `_copy` es `DoubleRatchet.from_dict(self.to_dict())`, una copia completa e independiente; `_commit` es `self.__dict__.update(work.__dict__)`.

**`summary()`**, para la orden `/state` del cliente:

```python
{"Ns": 2, "Nr": 3, "PN": 1, "skipped": 1, "dh_steps": 4,
 "DHs": "3fa9c2d1", "DHr": "8b07e4a2", "RK": "c41d09e7", "CKs": "5e2a7b10", "CKr": "a90f33c8"}
```

con las claves como sus primeras ocho cifras hexadecimales (la pública de `DHs`, no la privada) y `None` donde no hay cadena. La sesión falsa de Santiago ya devuelve estas mismas claves, y su cliente las muestra con `/state` y usa `skipped`, que es un número, para avisar de los mensajes que faltan: no se cambian sin hablarlo con él.

**`to_dict()`**, todo en base64, **incluida la privada de `DHs` y las claves saltadas**, porque es lo que un teléfono guarda en disco y lo que Eve roba:

```json
{"version": 1, "DHs": "...", "DHr": "...", "RK": "...", "CKs": "...", "CKr": null,
 "Ns": 0, "Nr": 3, "PN": 2, "dh_steps": 2,
 "MKSKIPPED": [{"dh": "...", "n": 1, "mk": "...", "step": 2}]}
```

`MKSKIPPED` va como lista porque JSON no admite claves que sean tuplas.

**Comprobación rápida mientras escribes**: con una $SK$ al azar y un par de Bob, Alice cifra tres mensajes, Bob los descifra en el orden 3, 1, 2 y responde; Alice descifra la respuesta.

## 7. `mirror.py`

Es lo que hace a Eve un atacante honesto: repite la recepción de Bob sobre una copia de su estado robado, en las dos direcciones, **sin inyectar nada**, y explica cada resultado con un `reason` de la sección 5.9 del maestro. Las firmas están en la sección 5.13 del maestro. `attacker.py`, de Santiago, lee el registro de Eve, decide para cada mensaje si fue enviado por la víctima y si es posterior al robo, y te llama.

**`PassiveMirror(stolen, ad)`** guarda dos cosas aparte:

1. **Para lo que recibe la víctima**, una copia privada del trinquete robado: `DoubleRatchet.from_dict(stolen.to_dict())`.
2. **Para lo que envía la víctima**, lo robado de su cadena de envío: la pública de `DHs`, `CKs` y `Ns`, y un diccionario propio de claves de envío saltadas, de $n$ a clave.

**`attempt(header, ciphertext, *, sent_by_victim, after_theft)`**:

- **Mensaje recibido por la víctima** (`sent_by_victim` falso): `plaintext, path = self._recv.decrypt_explained(header, ciphertext, self.ad)`, y el camino se traduce así: `"skipped"` a `skipped_key`, `"current_chain"` a `receiving_chain` y `"new_chain"` a `stolen_ratchet_key`. Si lanza cualquier `E2EChatError`, ilegible: `new_ratchet_key` si `after_theft`, `deleted_key` si no.
- **Mensaje enviado por la víctima** (`sent_by_victim` verdadero): si `header.dh` es la pública robada de `DHs` y la clave de `header.n` está en el diccionario propio, o `header.n` es mayor o igual que el contador propio, avanza la cadena guardando las intermedias, saca la clave de mensaje y abre el sobre con `concat(self.ad, header)`: legible, `sending_chain`. Si no, o si el sobre no abre, ilegible: `new_ratchet_key` o `deleted_key` según `after_theft`.

El espejo **nunca modifica el objeto robado** que recibe.

**Lo que tiene que dar con el guion de la demostración** (sección 5.16 del maestro), mensaje por mensaje:

| Mensajes | `reason` | Por qué |
|---|---|---|
| A1 a A4, A6, B1, B2 | `deleted_key` | Bob ya los procesó y borró sus claves antes del robo. |
| A5 | `skipped_key` | Se perdió; Bob guardó su clave al recibir A6. |
| B3, B4 | `sending_chain` | Bob los cifra con la cadena de envío que Eve robó. |
| A7 | `stolen_ratchet_key` | Alice giró con la pública vigente de Bob, cuya privada Eve tiene. |
| B5, A8, B6 | `new_ratchet_key` | Bob ya generó un par que Eve nunca vio. |

Con el guion, el estado se roba después de A6: en ese momento la `DHs` de Bob es un par que todavía no ha usado para enviar (`Ns` vale $0$), y B3 y B4 salen con ella.

## 8. `baselines.py`

Las dos columnas de comparación de la sección 6.9 del maestro y la simulación del guion. Las firmas públicas están en su sección 5.14; las de los métodos, a tu criterio, con esta forma sugerida:

```python
class StaticKeySession:
    def __init__(self, sk: bytes) -> None: ...                # key = HKDF(sk, salt 0^32, "E2EChat_Static", 32)
    def encrypt(self, plaintext: bytes) -> bytes: ...         # random 12-byte nonce || AES-GCM
    def decrypt(self, data: bytes) -> bytes: ...
    def attempt(self, data: bytes) -> bytes | None: ...       # what a thief of this state reads

class SymmetricRatchetSession:
    def __init__(self, sk: bytes, is_alice: bool) -> None: ...  # HKDF(sk, salt 0^32, "E2EChat_Symmetric", 64), split in two chains
    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]: ...   # (u32(n), ciphertext)
    def decrypt(self, header: bytes, ciphertext: bytes) -> bytes: ...
    def attempt(self, header: bytes, ciphertext: bytes, *, sent_by_owner: bool) -> bytes | None: ...
```

- **Clave fija**: una sola clave derivada de $SK$ para todo; el que roba el estado lo lee todo, antes y después.
- **Trinquete solo simétrico**: los primeros $32$ bytes son la cadena de Alice hacia Bob y los otros $32$ la de Bob hacia Alice; cada mensaje avanza su cadena con tu `kdf_ck` y se cifra con tu `seal`, con el encabezado `u32(n)` como dato asociado; con claves saltadas, para tolerar a A5. Es la variante B del proyecto 17 por sí sola. Quien roba el estado no lee el pasado (salvo las saltadas) y lo lee todo después, porque nada nuevo entra en las cadenas.
- `attempt` trabaja sobre una copia: no cambia el estado robado.

**`load_script(path)`**: lee `demo/guion.json` con `encoding="utf-8"` y comprueba que las etiquetas no se repiten y que `drop` y `steal_after` existen en `messages`; si no, `ValueError`.

**`run_comparison(script)`**, en un solo proceso y sin red:

1. Una $SK$ al azar y las tres sesiones de cada lado: `StaticKeySession`, `SymmetricRatchetSession` y el `DoubleRatchet` (`init_alice` e `init_bob` con un par de Bob).
2. Recorre los mensajes en orden: el remitente cifra en las tres; si la etiqueta está en `drop`, el mensaje se graba pero no se entrega; si no, el destinatario descifra.
3. Justo después de procesar `steal_after`, copia los tres estados de la víctima (para el doble trinquete, con tu `PassiveMirror`).
4. Al terminar, intenta cada mensaje grabado con las tres copias robadas y devuelve una `ComparisonRow` por etiqueta, con `after_theft` según su posición respecto de `steal_after`.

**Lo que tiene que dar** (tabla de la sección 6.9 del maestro):

| Mensajes | `static` | `symmetric` | `double` |
|---|---|---|---|
| A1 a A4, A6, B1, B2 | Verdadero | Falso | Falso |
| A5 | Verdadero | Verdadero | Verdadero |
| B3, B4, A7 | Verdadero | Verdadero | Verdadero |
| B5, A8, B6 | Verdadero | Verdadero | Falso |

## 9. Las pruebas: reglas comunes

- **Una prueba por propiedad**, con nombre que la diga (`test_tampered_message_leaves_state_unchanged`), en inglés como el resto del código, con un docstring de una línea.
- **Sin azar irrepetible**: cuando hace falta azar, `random.Random(semilla)`; las claves sí son aleatorias, pero ninguna prueba depende de su valor.
- **Los valores esperados se escriben a mano**: los vectores, la tabla del guion, las longitudes. Nunca se calcula el valor esperado con el mismo código que se prueba.
- **Asíncronas**: con `asyncio_mode = "auto"` en `pyproject.toml`, una prueba `async def` corre sola, sin decorador.
- **Rápidas**: `python -m pytest -q` entero en menos de un minuto. Las $300$ semillas de las entregas desordenadas se pueden marcar con `@pytest.mark.slow` si pasan de unos segundos.
- **Archivos temporales** con el *fixture* `tmp_path` de `pytest`, nunca en `state/` ni en `logs/`.
- Cada módulo nuevo del núcleo llega con su prueba, escrita o revisada por ti (sección 7.6 del maestro).

## 10. Catálogo de pruebas

El nombre de cada función de prueba y lo que comprueba. Se puede añadir lo que haga falta; lo que no se debe es quitar una sin hablarlo.

**`tests/conftest.py`**, *fixtures* comunes:

| *Fixture* | Da |
|---|---|
| `alice_identity`, `bob_identity` | `IdentityKeyPair.generate()` |
| `bob_store` | `PreKeyStore` de Bob con su preclave firmada y cinco de un solo uso |
| `bob_bundle`, `bob_bundle_no_opk` | El paquete de Bob con y sin preclave de un solo uso |
| `ratchet_pair` | Un `DoubleRatchet` de Alice y uno de Bob, de una $SK$ al azar |
| `session_pair` | Dos `Session` ya establecidas (Alice envió y Bob aceptó) |
| `script` | `load_script("demo/guion.json")` |
| `relay` | Asíncrono: un `RelayServer` en `127.0.0.1`, puerto $0$, con registro en `tmp_path`; da la URL y la ruta del registro |
| `make_client` | Asíncrono: fabrica `ChatClient` conectados a `relay`, cada uno con su carpeta de estado en `tmp_path` |

**`tests/test_primitives.py`** (vectores de la sección 7.1 del maestro, con los valores que da el plan de Daniel en su sección 6):

| Prueba | Comprueba |
|---|---|
| `test_x25519_rfc7748_public_keys` | Las dos públicas del RFC 7748, sección 6.1, desde las privadas con `load_dh_private`. |
| `test_x25519_rfc7748_shared_secret` | `dh` da el secreto del RFC en los dos sentidos. |
| `test_dh_rejects_wrong_length` | Pública de $31$ bytes: `EncodingError`. |
| `test_dh_rejects_zero_public_key` | Pública de $32$ bytes nulos: `EncodingError`. |
| `test_encode_decode_pk` | `decode_pk(encode_pk(p)) == p`; prefijo o longitud malos: `EncodingError`. |
| `test_ed25519_rfc8032_test1` | Pública y firma del mensaje vacío, prueba 1 del RFC 8032. |
| `test_verify_raises_signature_error` | Firma o mensaje cambiados: `SignatureError`. |
| `test_hkdf_rfc5869_a1` | Los $42$ bytes del apéndice A.1. |
| `test_hmac_rfc4231_case2` | El caso 2 del RFC 4231 (clave `Jefe`). |
| `test_sha512_abc` | El valor de `abc`. |
| `test_aead_roundtrip_and_length` | Descifra lo cifrado; la salida mide el texto más $16$. |
| `test_aead_tampering_raises_decryption_error` | Texto cifrado, dato asociado o nonce cambiados: `DecryptionError`. |
| `test_private_bytes_roundtrip` | `load_dh_private` y `load_signing_private` devuelven claves con la misma pública. |
| `test_only_primitives_imports_cryptography` | Lee los `.py` de `e2echat/` y ninguno, salvo `primitives.py`, importa `cryptography`. |

**`tests/test_encoding.py`**: `test_b64_roundtrip`, `test_b64d_rejects_garbage`, `test_u16_u32_are_big_endian` (`u32(1) == b"\x00\x00\x00\x01"`), `test_u16_u32_reject_out_of_range` y `test_read_u32_offset_and_short_input`.

**`tests/test_keys.py`** (sección 7.2 del maestro):

| Prueba | Comprueba |
|---|---|
| `test_binding_signature_verifies` | `verify_binding()` pasa con una identidad nueva. |
| `test_binding_fails_if_dh_key_changed` | Con otra `dh`, `SignatureError`. |
| `test_identity_to_bytes_is_65_bytes` | $65$ bytes, el primero `0x05`. |
| `test_bundle_verify_ok` | Un paquete bien armado verifica. |
| `test_bundle_rejects_swapped_signed_prekey` | Otra $SPK$ con la firma vieja: `SignatureError`. |
| `test_bundle_rejects_bad_signature` | Un byte de la firma cambiado: `SignatureError`. |
| `test_one_time_prekey_ids_never_reused` | Identificadores crecientes, también tras consumir y crear más. |
| `test_consume_twice_raises` | La segunda vez, `UnknownPreKeyError`. |
| `test_unknown_signed_prekey_raises` | Identificador inexistente: `UnknownPreKeyError`. |
| `test_public_prekeys_match_private` | Cada pública de `public_one_time_prekeys` corresponde a su privada. |
| `test_dict_roundtrips` | `to_dict` y `from_dict` son inversas en identidad, almacén y paquete. |
| `test_from_dict_rejects_bad_lengths` | Una clave de $31$ bytes: `EncodingError`. |

**`tests/test_x3dh.py`**:

| Prueba | Comprueba |
|---|---|
| `test_same_sk_with_one_time_prekey` | Alice y Bob derivan la misma $SK$. |
| `test_same_sk_without_one_time_prekey` | Igual, con tres Diffie-Hellman. |
| `test_lengths` | $SK$ de $32$ bytes y $AD$ de $130$. |
| `test_ad_puts_initiator_first` | $AD$ empieza por la identidad de Alice en los dos lados. |
| `test_kdf_x3dh_uses_f_and_zero_salt` | `kdf_x3dh(xs)` es `hkdf_sha256(b"\xff" * 32 + b"".join(xs), bytes(32), b"E2EChat_X3DH", 32)`. |
| `test_initiate_rejects_bad_signed_prekey_signature` | `SignatureError`. |
| `test_initiate_rejects_bad_binding` | `SignatureError`. |
| `test_respond_rejects_bad_binding` | `SignatureError`. |
| `test_sk_changes_with_each_key` | $SK$ distinta si cambia la identidad de Alice, la efímera, la $SPK$ o la $OPK$. |
| `test_respond_does_not_consume_one_time_prekey` | Tras `x3dh_respond`, la $OPK$ sigue en el almacén. |
| `test_respond_unknown_prekey_raises` | $OPK$ ya consumida: `UnknownPreKeyError`. |
| `test_initial_header_dict_roundtrip` | Con y sin `one_time_prekey_id`. |

**`tests/test_fingerprint.py`**: `test_libsignal_vector` (el número `300354…079131` con las identidades de $33$ bytes del plan de Daniel), `test_same_number_both_ways`, `test_changes_with_either_identity`, `test_fingerprint_is_30_digits` y `test_format_has_twelve_groups`.

**`tests/test_envelope.py`**:

| Prueba | Comprueba |
|---|---|
| `test_header_roundtrip` | `Header.from_bytes(h.to_bytes()) == h`. |
| `test_header_layout` | $40$ bytes: `dh`, `pn` y `n` en ese orden, *big endian*. |
| `test_header_rejects_wrong_length` | $39$ o $41$ bytes: `EncodingError`. |
| `test_concat_has_length_prefix` | Los dos primeros bytes son `u16(len(ad))`. |
| `test_concat_is_injective` | Dos pares distintos `(ad, header)` nunca dan la misma cadena, también cuando uno de los `ad` es prefijo del otro. |
| `test_message_keys_split` | $32$ y $12$ bytes, iguales a `hkdf_sha256(mk, bytes(32), b"E2EChat_MessageKeys", 44)` partido. |
| `test_seal_open_roundtrip` | |
| `test_open_rejects_tampering` | Texto cifrado o dato asociado cambiados: `DecryptionError`. |

**`tests/test_ratchet.py`** (sección 7.2 del maestro):

| Prueba | Comprueba |
|---|---|
| `test_kdf_rk_salt_is_root_key` | `kdf_rk(rk, d)` coincide con HKDF con sal `rk` y material `d`, y no con los papeles cambiados. |
| `test_kdf_ck_constants` | La clave de mensaje es `hmac_sha256(ck, b"\x01")`, la cadena siguiente `hmac_sha256(ck, b"\x02")`, y son distintas. |
| `test_first_message_alice_to_bob` | |
| `test_bob_cannot_send_first` | `encrypt` de Bob antes de recibir: `ProtocolError`. |
| `test_roundtrip_100_messages_random_turns` | Cien mensajes con turnos de longitud aleatoria (semilla fija). |
| `test_header_carries_pn_and_n` | Los valores de `pn` y `n` en un guion conocido. |
| `test_new_ratchet_key_each_turn` | Cada cambio de turno trae una `dh` nueva. |
| `test_tampered_message_leaves_state_unchanged` | `to_dict()` antes y después de un `DecryptionError` son iguales. |
| `test_too_many_skipped_per_chain` | `n` mayor que $N_r$ + `MAX_SKIP`: `TooManySkippedError` y estado intacto. |
| `test_too_many_skipped_per_session` | Superar `MAX_SKIPPED_TOTAL` sumando cadenas: `TooManySkippedError`. |
| `test_skipped_keys_expire_after_five_steps` | Una clave saltada sigue tras cuatro pasos de Diffie-Hellman y desaparece en el quinto. |
| `test_skipped_key_used_once` | El mensaje saltado descifra una vez; la segunda, `DecryptionError`. |
| `test_dict_roundtrip_mid_conversation` | Se serializa a mitad y la conversación sigue con el objeto reconstruido. |
| `test_decrypt_explained_paths` | Los tres caminos: `"current_chain"`, `"new_chain"` y `"skipped"`. |
| `test_summary_fields` | Las claves de `summary()` y que no contiene ninguna privada. |

**`tests/test_ratchet_delivery.py`** (sección 7.3 del maestro). Un simulador con `random.Random(semilla)`: en cada paso, o una de las partes envía (Bob solo después de haber recibido algo), o se entrega a su destinatario un mensaje cualquiera de los que están en vuelo (eso da la permutación), con probabilidad $0.1$ de perderlo y $0.05$ de entregarlo dos veces. Así el guion respeta la causalidad: nadie responde a lo que aún no recibió.

| Prueba | Comprueba |
|---|---|
| `test_permuted_delivery` | Con `@pytest.mark.parametrize` sobre $300$ semillas: todo mensaje entregado da su texto plano. |
| `test_duplicate_fails_without_state_change` | La segunda entrega lanza `DecryptionError` y el estado no cambia. |
| `test_session_survives_loss` | Tras perder un mensaje, la conversación sigue en los dos sentidos. |

**`tests/test_session.py`** (con Daniel, en el paso Juan 9):

| Prueba | Comprueba |
|---|---|
| `test_three_messages_any_order` | A1, A2 y A3 enviados con Bob desconectado, recibidos en los seis órdenes posibles. |
| `test_repeated_initial_matches` | El segundo mensaje trae el mismo `initial`, `matches_initial` es verdadero y `decrypt` funciona. |
| `test_initial_dropped_after_first_reply` | Tras la primera respuesta de Bob, los mensajes de Alice traen `initial` nulo. |
| `test_opk_consumed_only_after_success` | Primer mensaje alterado: `DecryptionError` y la $OPK$ sigue; con el bueno, se consume. |
| `test_accept_twice_raises` | Aceptar dos veces el mismo primer mensaje: `UnknownPreKeyError`. |
| `test_accept_without_initial_raises` | `ProtocolError`. |
| `test_wire_message_dict_roundtrip` | |
| `test_session_dict_roundtrip` | La conversación sigue tras serializar las dos sesiones. |
| `test_peer_identity` | Alice ve la identidad de Bob y Bob la de Alice. |

**`tests/test_mitm.py`**: `test_fake_bundle_verifies` (Alice no puede notarlo), `test_fake_bundle_uses_victim_name`, `test_each_bundle_has_new_one_time_prekey`, `test_read_first_and_following_messages` y `test_safety_numbers_differ` (Alice con la identidad falsa, Bob con la real de Alice).

**`tests/test_mirror.py`**: una prueba por `reason`, cada una con un guion mínimo, y una de no interferencia:

| Prueba | Comprueba |
|---|---|
| `test_reasons_constant` | `REASONS` tiene los seis valores de la sección 5.9 del maestro. |
| `test_skipped_key` | Un mensaje perdido antes del robo se lee: `skipped_key`. |
| `test_receiving_chain` | Un mensaje de Alice en la misma cadena, después del robo: `receiving_chain`. |
| `test_sending_chain` | Un mensaje de Bob con la cadena robada: `sending_chain`. |
| `test_stolen_ratchet_key` | La respuesta de Alice a la clave robada: `stolen_ratchet_key`. |
| `test_deleted_key` | Un mensaje ya procesado antes del robo: `deleted_key`. |
| `test_new_ratchet_key` | Tras el par nuevo de Bob: `new_ratchet_key`. |
| `test_does_not_modify_stolen_state` | El `to_dict()` del trinquete robado no cambia. |

**`tests/test_baselines.py`**: `test_static_roundtrip`, `test_symmetric_roundtrip`, `test_symmetric_skipped_key`, `test_load_script` ($14$ mensajes, etiquetas únicas, `drop` igual a `["A5"]`) y `test_run_comparison_matches_table` (la tabla de la sección 8 de este plan).

**`tests/test_security.py`** (sección 7.4 del maestro):

| Prueba | Comprueba |
|---|---|
| `test_forward_secrecy_keys_not_in_state` | Tras descifrar, ni la clave de mensaje ni la de cadena anterior aparecen entre los bytes de `to_dict()`, y un atacante sobre esa copia no lee el mensaje. |
| `test_post_compromise_reasons` | El guion entero con dos `Session`, el robo tras A6 y el espejo: el `reason` de cada etiqueta, el de la tabla de la sección 7 de este plan. |
| `test_comparison_columns` | `run_comparison` da las tres columnas esperadas. |
| `test_header_tampering_each_byte` | Cada uno de los $40$ bytes del encabezado cambiado: falla y el estado no cambia. |
| `test_ciphertext_tampering` | Un byte del texto cifrado: lo mismo. |
| `test_replay_message_and_initial` | El mismo mensaje dos veces, y el mismo primer mensaje dos veces. |
| `test_swapped_signed_prekey_aborts` | `SignatureError` en `Session.start`. |
| `test_bundle_without_one_time_prekey` | La sesión se establece con tres Diffie-Hellman. |
| `test_intermediary_detected` | Con `FakeIdentity`, Eve lee el primer mensaje de Alice y los números de seguridad de los dos no coinciden. |

**Las pruebas de Eve, de los clientes y del panel** se escriben contra código que ya está en `main` (sección 9.6 del maestro). Donde el contrato no decía nada, Santiago fijó criterios que están en su plan, en las secciones 8 (Eve), 9 (clientes) y 11 (panel), bajo «Criterios fijados en el paso Santiago N»: las pruebas los comprueban, y si una pide otra cosa, se habla antes de cambiar el código o la prueba. Corren cuando estén en `main` los módulos de Daniel que ese código importa (`errors`, `encoding`, `keys` y `fingerprint`).

**`tests/test_server.py`** (asíncronas, con el *fixture* `relay` y conexiones de `websockets` sin cliente; contrato en las secciones 5.8, 5.9 y 5.17 del maestro):

| Prueba | Comprueba |
|---|---|
| `test_hello_reports_registered` | `ok` con `registered` falso para un usuario nuevo y verdadero tras `register`. |
| `test_fetch_bundle_pops_one_time_prekey` | Cada paquete trae una $OPK$ distinta, y Eve ya no la tiene. |
| `test_bundle_without_one_time_prekeys` | Agotadas, `one_time_prekey` es nulo. |
| `test_prekeys_low_below_five` | El dueño conectado recibe `prekeys_low`. |
| `test_fetch_identity_does_not_consume` | |
| `test_queue_for_offline_user` | Lo enviado a un desconectado se entrega tras su `hello`. |
| `test_message_stays_until_ack` | Sin `ack`, una reconexión lo vuelve a entregar. |
| `test_drop_logs_before_dropping` | Con `drop`, el registro tiene `stored` y después `dropped`, y el mensaje no llega. |
| `test_shuffle_delivers_everything` | Con `shuffle`, llegan todos. |
| `test_swap_bundle_serves_forged` | Con `evil="swap-bundle"`, el paquete de Bob pedido por Alice trae otra identidad, `bundle_served` lleva `forged` verdadero y el mensaje de Alice produce `mitm_read` con su texto y no le llega a Bob. |
| `test_log_events_have_time` | Todo evento del registro trae `time` y los campos de la sección 5.9 del maestro. |
| `test_unknown_type_returns_error` | |

**`tests/test_client.py`** (asíncronas, con `make_client`):

| Prueba | Comprueba |
|---|---|
| `test_registers_on_first_connect` | El primer `connect` registra el paquete del usuario; una reconexión no. |
| `test_message_to_offline_peer` | Alice envía con Bob desconectado; Bob se conecta y lo recibe con `next_message()`. |
| `test_restart_both_clients` | Se cierran y se reabren los dos clientes con los mismos archivos de estado, y la conversación sigue. |
| `test_r1_state_saved_before_send` | Si el envío falla después de guardar, el estado guardado ya tiene $N_s$ avanzado: no se repite una clave. |
| `test_r3_duplicate_discarded` | Un `deliver` repetido con el mismo `msg_id` se descarta sin error. |
| `test_reregisters_after_server_restart` | Cada envío anota su `msg_id` en `sent_msg_ids` en cuanto vuelve el `ok`. Con una Eve nueva, el cliente se registra de nuevo, vacía `seen_msg_ids` y `sent_msg_ids` (la Eve nueva numera desde $1$) y la conversación sigue. |
| `test_reregisters_with_new_state` | Con la carpeta de estado vacía y la misma Eve, que ya conoce al usuario, el cliente se registra de nuevo y el primer mensaje del otro se descifra. |
| `test_simultaneous_start_converges` | Alice y Bob inician sesión a la vez y sus mensajes se cruzan dos veces: todos se descifran, sin avisos, y el primer intercambio sin cruce los deja en la misma sesión, con la otra archivada (sección 5.6 del maestro). |
| `test_archive_keeps_five_sessions` | Alice empieza de cero siete veces; Bob guarda sus cinco sesiones anteriores, de la más reciente a la más vieja, y avisa una vez por cada identidad nueva. |
| `test_rejects_state_of_version_1` | Un archivo de estado de la versión 1 lanza `ValueError` y queda como estaba. |
| `test_state_file_is_valid_json` | El archivo de estado tiene la forma de la sección 5.15 del maestro, en su versión 2, y no quedan temporales. |
| `test_safety_numbers_match` | `safety_number` da lo mismo en los dos clientes. |

**`tests/test_integration.py`** (sección 7.5 del maestro):

| Prueba | Comprueba |
|---|---|
| `test_one_process_script` | El guion con dos `Session` y una lista que hace de Eve, con A5 perdido. Es la prueba del hito 2. |
| `test_network_script_and_attacker` | Eve en `127.0.0.1` con `drop` de $\{7\}$, dos clientes, el guion por la red, la copia del estado de Bob tras A6 y `attack()` sobre el registro: los catorce `reason` de la tabla. |

**`tests/test_attacker.py`**: `test_attack_rows_match_table`, `test_theft_point_from_seen_and_sent_msg_ids`, `test_theft_point_counts_sent_messages` (un mensaje que la víctima envió antes del robo, después de su último recibido, sale `deleted_key`), `test_attack_reads_archived_session` (una sesión archivada del estado robado lee sus mensajes), `test_attack_log_events` (`state_loaded`, un `attempt` por mensaje y los `baseline` con `--comparison`) y `test_follow_picks_new_lines` (en un hilo, con `stop`).

**`tests/test_dashboard.py`**: `test_iter_events_in_order` (por `time`, a igual `time` primero el evento de Eve, y cada uno con su `source`), `test_iter_events_follow`, `test_replay_keeps_order`, `test_routes_return_200` (`/`, `/panel.css`, `/panel.js` y `/guion.json`), `test_sse_format` (cada evento como `data: {...}` y una línea en blanco; `/events` no se cierra solo, ni al acabar una repetición, así que la prueba lee los eventos que espera y corta) y `test_binds_only_localhost`.

## 11. Tus pasos en orden

Los pasos van en orden, pero sin fechas: puedes hacerlos de seguido, a tu ritmo. Solo obliga a esperar la columna «Necesita antes»: un paso que necesita algo de otro no se cierra hasta que eso está en `main`, y mientras tanto puedes adelantar el siguiente contra el contrato. Como escribes las pruebas casi siempre antes que el código que prueban, varias de tus entregas son las que esperan los otros dos. Los pasos «Común» se hacen entre los tres (sección 9.1 del maestro); las entregas que otro espera van en negrita.

| Paso | Qué haces | Necesita antes | Termina con |
|---|---|---|---|
| Juan 1 | Preparas tu computador (sección 2) | El repositorio (Santiago 1) | `pytest` corre en tu computador |
| Juan 2 | Lees las secciones 1 a 3, 7.2 y 8 del doble trinquete y las secciones 2 y 3 de X3DH (sección 2, punto 6) | | Puedes dibujar las tres cadenas |
| Común 1 | Sesión de contrato. Como el código llegó antes, la hace Santiago solo, con tu visto bueno y el de Daniel: repasa la sección 5 del maestro contra el código de `main` y confirma los puntos que el código añadió (sección 9.6 del maestro). **Hecho el 10 de diciembre de 2026** | Lo que prepara Santiago (Santiago 3) | Contrato confirmado (versión 1) |
| Común 2 | Reunión con el profesor. **Se dio por terminado el 15 de diciembre de 2026** | Común 1 | |
| Juan 3 | `conftest.py`, `test_primitives.py` y `test_encoding.py` | Común 1 | **En `main`** |
| Juan 4 | `envelope.py` y `test_envelope.py` | Las primitivas (Daniel 3) | **En `main`** |
| Juan 5 | `test_keys.py`, `test_x3dh.py` y `test_fingerprint.py` | Común 1 | **Pruebas del llavero, X3DH y números en `main`** |
| Juan 6 | `ratchet.py`: `kdf_rk` y `kdf_ck`; `DoubleRatchet` con su estado, `init_alice`, `init_bob`, `encrypt`, `decrypt_explained`, `_skip_message_keys`, `_dh_ratchet`, `_copy` y `_commit`; `to_dict`, `from_dict`, `summary` y las pruebas básicas de `test_ratchet.py` | Juan 4 | **`ratchet` en `main`** |
| Juan 7 | `test_ratchet.py` completo, con los topes y la edad de las claves saltadas | Juan 6 | |
| Juan 8 | `test_ratchet_delivery.py` con sus $300$ semillas | Juan 6 | |
| Común 3 | Primer ensayo de red con Santiago y Daniel, en el hotspot y con la sesión real, que los clientes usan desde Santiago 13: llevas tu portátil (sección 12) y corres `pytest` entero en él. **Hecho el 14 de diciembre de 2026** | Los clientes con la sesión real (Santiago 13) | Tu portátil habla con Eve y `pytest` pasa entero en él |
| Juan 9 | Con Daniel (su paso Daniel 8), `test_session.py` y la prueba en un proceso | La sesión de Daniel (Daniel 7) | Con Común 3, el hito 2 |
| Juan 10 | `mirror.py` y `test_mirror.py` | La sesión en `main` (Daniel 8) | **`mirror` en `main`** |
| Juan 11 | `baselines.py`: las dos sesiones, `load_script`, `run_comparison` y `test_baselines.py` | Daniel 8 | **`baselines` en `main`** |
| Juan 12 | `test_security.py` y `test_mitm.py` | El intermediario (Daniel 9) | |
| Juan 13 | `test_server.py`; revisas el servidor de Santiago | El servidor (Santiago 7) | |
| Juan 14 | `test_client.py` y `test_integration.py`; los escribió Santiago (sección 9.6 del maestro) | Los clientes con la sesión real (Santiago 13) | |
| Común 4 | Primer ensayo completo en los tres computadores, como Bob. **Hecho el 14 de diciembre de 2026** | Juan 14 | |
| Juan 15 | `test_attacker.py` y `test_dashboard.py` | El atacante y el panel (Santiago 15 y Santiago 16) | |
| Común 5 | Segundo ensayo. **Hecho el 15 de diciembre de 2026** | Común 4 | |
| Común 6 | **Congelamiento del núcleo**: desde aquí solo se corrigen errores. **Se dio por terminado el 15 de diciembre de 2026** | Común 5 y Juan 15 | `pytest` entero en verde en los tres computadores |
| Juan 16 | Secciones 4 (doble trinquete), 5 (sobre del mensaje) y 7 (evaluación) del informe; revisas el panel 3 de Santiago. **Se dio por terminado el 15 de diciembre de 2026: el informe lo escribe Santiago (Santiago 18) y el panel lo revisa él (Santiago 17)** | El panel, fase 2 (Santiago 17), para la revisión | Borradores |
| Juan 17 | Tus diapositivas de los problemas 2 y 3; la tabla del atacante y la de pruebas para la sección 7. **Se dio por terminado el 15 de diciembre de 2026: las diapositivas y las tablas las hace Santiago (Santiago 18)** | Juan 16 | |
| Común 7 | Ensayo en el salón, si se puede. **Se dio por terminado el 15 de diciembre de 2026** | Común 6 | |
| Común 8 | Dos ensayos cronometrados; en el segundo presentas el problema y la arquitectura. **Se dio por terminado el 15 de diciembre de 2026** | Juan 17 | |
| Común 9 | Entrega. **Se dio por terminado el 15 de diciembre de 2026** | Común 8 | |

## 12. Tu papel en la demostración: Bob

El guion completo está en la sección 8.2 del maestro, y los textos exactos, en `demo/guion.json`. Tenlos impresos o en una ventana aparte.

**Antes de empezar**, en tu portátil y conectado al hotspot:

1. Comprueba que llegas a Eve, con la dirección que te dé Santiago:

```powershell
Test-NetConnection 192.168.x.y -Port 8765
```

Tiene que decir `TcpTestSucceeded : True`. En macOS o Linux, `nc -vz 192.168.x.y 8765`.

2. Aparta los estados del último ensayo, `state` y `state-mitm`, para que las dos escenas empiecen con estado nuevo. Si quedara un `state-mitm` viejo, en la escena del intermediario Alice ya tendría sesión contigo, no pediría tu paquete y Eve no podría suplantarte.

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "state", "state-mitm") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

3. Regístrate una vez con la Eve de la demostración: conéctate y sal con `/quit`. **No envíes ningún mensaje de prueba**: Eve pierde el séptimo que recibe, que tiene que ser A5.

```powershell
.venv\Scripts\python -m e2echat.client bob --server ws://192.168.x.y:8765
```

**Durante la demostración** (los números son los pasos de la sección 8.2 del maestro):

| Paso | Qué haces |
|---|---|
| 1 | Estás desconectado. |
| 2 | Te conectas, recibes A1, A2 y A3, haces `/chat alice` y envías B1 y B2. |
| 3 | Recibes A4 y A6; el cliente avisa que falta un mensaje (la clave de A5 queda guardada). |
| 4 | **El robo**: dejas el cliente abierto, te alejas del computador y Santiago copia `state\bob.json` a la memoria USB. |
| 6 | Vuelves y envías B3 y B4; recibes A7. |
| 7 | Envías B5, recibes A8 y envías B6. |
| 9 | Escena del intermediario, con estado nuevo: `.venv\Scripts\python -m e2echat.client bob --server ws://192.168.x.y:8765 --state-dir state-mitm` y `/safety alice`. Lees tus cifras en voz alta, frente a Alice. |

## 13. Informe y presentación

**Desde el 15 de diciembre de 2026, el informe completo y las diapositivas los hace Santiago (Santiago 18)**: lo que sigue queda como lo que deben cubrir las secciones de tus componentes y lo que presentas.

**Tus secciones del informe** (sección 10.1 del maestro):

- **4, Doble trinquete**: las tres cadenas de derivación; el trinquete simétrico como generador con resistencia al retroceso y el de Diffie-Hellman como resiembra con entropía nueva (Definición 28 de las notas); los mensajes desordenados con lo que cuestan (sección 6.4 del maestro); los enunciados de las dos propiedades de la sección 10.2 del maestro.
- **5, Sobre del mensaje**: el cifrado autenticado con el encabezado como dato asociado, el nonce derivado (D3) y por qué AES-GCM es correcto aquí (D2 y la regla R1).
- **7, Evaluación**: las pruebas, con su número y lo que cubren; los vectores conocidos; la tabla del atacante y la comparación; la captura de Wireshark que te pase Santiago.

**Tu bloque de la presentación** (sección 10.3 del maestro), los problemas 2 y 3: las dos cadenas, las dos propiedades, la conexión con la Definición 28 y el panel 3. En el ensayo rotado presentas el problema y la arquitectura de Santiago.

## 14. Preguntas que te pueden hacer

| Pregunta | Por dónde va la respuesta |
|---|---|
| ¿Por qué la conversación tarda un turno en curarse? | Fila A7: Alice gira con la pública vigente de Bob, cuya privada Eve robó; se cura cuando Bob genera un par nuevo. |
| ¿Qué cuesta tolerar mensajes perdidos? | Cada clave guardada es una excepción al secreto hacia adelante (A5), y hacen falta topes contra un remitente malicioso. |
| ¿Es seguro un nonce derivado con AES-GCM? | Sí, porque cada clave se usa una vez; el peligro es que el estado retroceda (Proposición 103 de las notas y regla R1). |
| ¿Y si Eve sigue activa después del robo? | Puede suplantar a Bob y quedarse en medio; la seguridad poscompromiso es contra quien solo escucha (sección 8.2 de la especificación). |
| ¿Por qué el encabezado va en claro? | Lo necesita el receptor para elegir la clave; es dato asociado, así que no se puede cambiar. Cifrarlo es la sección 4 de la especificación, que no se usa. |
| ¿Qué relación hay con la variante B del proyecto 17? | Es la columna del trinquete solo simétrico: protege el pasado, no cura el futuro. |
| ¿Cómo saben que las pruebas prueban algo? | Vectores de los RFC y de libsignal, valores esperados escritos a mano, entregas desordenadas con cientos de semillas. |

## 15. Lista de verificación

- [ ] `kdf_rk` con la clave raíz como sal y `kdf_ck` con `0x01` para la clave de mensaje, fijados por prueba.
- [ ] Descifrado transaccional: ningún error deja el estado a medias.
- [ ] Topes de $1000$ por cadena y $2000$ por sesión, y claves saltadas borradas a los cinco pasos.
- [ ] El espejo da los catorce `reason` del guion y no toca el estado robado.
- [ ] `run_comparison` da las tres columnas de la sección 6.9 del maestro.
- [ ] Todas las pruebas del catálogo existen y `python -m pytest -q` pasa en los tres computadores.
- [ ] Revisaste los *pull requests* de Eve, los clientes y el atacante.
- [ ] Probaste la conexión a Eve desde tu portátil en el hotspot.
