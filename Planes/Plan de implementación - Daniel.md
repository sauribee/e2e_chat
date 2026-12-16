# Plan de implementación - Daniel

Plan personal de Daniel para el chat cifrado de extremo a extremo tipo Signal. Le corresponde **todo lo del saludo inicial**: las primitivas, el llavero, X3DH, la sesión que une X3DH con el doble trinquete, los números de seguridad y las claves falsas con que Eve se hace pasar por Bob. En la demostración es **Alice**, en su propio portátil.

Este plan desarrolla, para Daniel, el [Plan de implementación - Maestro](<Plan de implementación - Maestro.md>). El maestro fija el diseño y, sobre todo, el **contrato entre módulos** (su sección 5): los nombres, los argumentos y los formatos que aquí se usan salen de allí. Si este plan y el contrato no coinciden, manda el contrato, y la diferencia se corrige en los dos. Los planes de los otros dos son [Plan de implementación - Juan](<Plan de implementación - Juan.md>) y [Plan de implementación - Santiago](<Plan de implementación - Santiago.md>).

Escrito el 5 de diciembre de 2026, con pasos numerados en lugar de un calendario, y adaptado el 6 de diciembre al repositorio `e2e_chat`. Las llamadas a la biblioteca que se dan aquí se comprobaron el 5 de diciembre con Python 3.12.10 y `cryptography` 50.0.2 en el computador de Eve.

## Índice

1. Tu papel en el equipo
2. Preparación de tu computador
3. Tus archivos y en qué paso los entregas
4. Lo que recibes de los demás
5. `errors.py`
6. `primitives.py`
7. `encoding.py`
8. `keys.py`
9. `x3dh.py`
10. `session.py`
11. `fingerprint.py`
12. `mitm.py`
13. Tus pasos en orden
14. Tu papel en la demostración: Alice
15. Informe y presentación
16. Preguntas que te pueden hacer
17. Lista de verificación

## 1. Tu papel en el equipo

**Lo que construyes.** Todo lo que va de los bytes de la biblioteca hasta la sesión que usa el cliente:

| Capa | Archivo | Para qué sirve |
|---|---|---|
| Base | `errors.py`, `primitives.py`, `encoding.py` | Las excepciones, los envoltorios de la biblioteca y los formatos. Todo el proyecto se apoya en ellos. |
| Saludo inicial | `keys.py`, `x3dh.py` | Identidades, preclaves, paquetes y el cálculo de $SK$. |
| Unión | `session.py` | Une X3DH con el doble trinquete de Juan. Es lo único que ve el cliente de Santiago. |
| Verificación | `fingerprint.py` | Los números de seguridad, la defensa contra el intermediario. |
| Ataque | `mitm.py` | La identidad falsa de Eve para la escena del intermediario. |

**Lo que no haces.** Nada de la red, de los clientes de consola, del atacante ni del panel web: eso es de Santiago. Tampoco el doble trinquete, que es de Juan. **Las pruebas oficiales las escribe Juan**, casi siempre antes que tu código: tu módulo está terminado cuando pasan. Mientras llegan, compruebas a mano con los casos que da cada sección de este plan. Si crees que una prueba pide algo distinto del contrato, lo hablas con Juan antes de cambiar el código o la prueba.

**Revisión cruzada.** Santiago revisa tus *pull requests* (llavero, X3DH, sesión, números e intermediario). Tú revisas los de Juan sobre el trinquete, el espejo y la comparación; el panel de Santiago lo revisa él mismo desde el 15 de diciembre de 2026 (Santiago 17). Revisar es leer el código hasta poder explicarlo en la presentación, no solo aprobarlo.

**Por qué tu parte va primero.** Las primitivas y `encoding.py` frenan a los otros dos: Juan las necesita para el sobre y el trinquete, y Santiago, `encoding.py`, para su sesión falsa. Por eso tus dos primeras entregas son de las primeras que otros esperan (sección 3).

## 2. Preparación de tu computador

Es el paso Daniel 1. Necesitas Python 3.12, Git y una cuenta de GitHub.

**1. Python 3.12.** En una terminal:

```powershell
python --version
```

Tiene que decir `Python 3.12.x`. Si no, se instala desde python.org la última 3.12 para Windows, marcando *Add python.exe to PATH*, y se abre una terminal nueva.

**2. Git y tu identidad.** Con Git instalado:

```powershell
git config --global user.name "Daniel ..."
```

```powershell
git config --global user.email "tu-correo@..."
```

**3. El repositorio.** Es `e2e_chat`, público en GitHub, y lo creó Santiago. Le pasas tu usuario de GitHub para que te invite como colaborador: como el repositorio es público, cualquiera puede clonarlo, pero solo los colaboradores pueden subir ramas. Aceptas la invitación desde el correo o desde github.com y clonas en una ruta corta, sin espacios ni tildes:

```powershell
git clone https://github.com/sauribee/e2e_chat.git C:\e2e_chat
```

Dentro del repositorio, el paquete de Python se llama `e2echat` y los cuatro planes están en la carpeta `Planes/`.

**4. El entorno de Python.** Desde la carpeta del repositorio:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

El script crea `.venv`, instala las dependencias fijadas en `requirements.txt` y corre las pruebas. `-ExecutionPolicy Bypass` vale solo para esa ejecución y no cambia la política de tu computador. Desde entonces, **todo se corre con el Python del entorno**, sin activarlo, para no depender de la política de ejecución:

```powershell
.venv\Scripts\python -m pytest -q
```

**Si tu portátil es macOS o Linux**, el equivalente es `python3.12 -m venv .venv`, después `.venv/bin/pip install -r requirements.txt` y `.venv/bin/python -m pytest -q`.

**5. Cómo trabajas con Git.** Una rama por entrega, con tu nombre delante:

| Rama | Contenido |
|---|---|
| `daniel/primitives` | `primitives.py` y `encoding.py` |
| `daniel/keys` | `keys.py` |
| `daniel/x3dh` | `x3dh.py` y `fingerprint.py` |
| `daniel/session` | `session.py` |
| `daniel/mitm` | `mitm.py` |

El ciclo de cada una:

```powershell
git switch main
```

```powershell
git pull
```

```powershell
git switch -c daniel/keys
```

Trabajas, haces commits en español con la forma `tipo: descripción` (por ejemplo `feat: llavero con preclaves de un solo uso`) y subes la rama:

```powershell
git push -u origin daniel/keys
```

Abres el *pull request* hacia `main` en github.com (o con `gh pr create`, si tienes GitHub CLI), pides revisión a Santiago y fusionas solo con las pruebas en verde y su visto bueno. Antes de pedir revisión corres `.venv\Scripts\python -m pytest -q` y `.venv\Scripts\python -m ruff check .`.

**6. Lecturas (paso Daniel 2).**

- La especificación de X3DH entera (secciones 1 a 4): signal.org/docs/specifications/x3dh/. La sección 3 es tu algoritmo; la 4 son tus preguntas de la presentación.
- Del doble trinquete, la sección 3.3 (inicialización) y la 7.1, que dice cómo se conecta con el saludo inicial: $SK$ como clave raíz, $AD$ como datos asociados y la preclave firmada de Bob como su primer par de trinquete.
- De las notas del curso (tabla de la sección 11 del maestro): §11.1 y §11.2 (Diffie-Hellman, CDH y DDH), §11.4 (intermediario, Diffie-Hellman autenticado y MQV) y §10.5 (firmas).

## 3. Tus archivos y en qué paso los entregas

| Archivo | En `main` al terminar el paso | Lo necesita | Contrato |
|---|---|---|---|
| `errors.py` | Común 1, la sesión de contrato | Todos | Maestro, 5.10 |
| `primitives.py` | **Daniel 3** | Juan (sobre y trinquete, Juan 4 y Juan 6) | Maestro, 5.1 |
| `encoding.py` | **Daniel 3** | Todos | Maestro, 5.1 |
| `keys.py` | **Daniel 4** | Juan (pruebas de X3DH, Juan 5) y Santiago (sesión falsa, Santiago 5, y registro de los clientes, Santiago 8) | Maestro, 5.3 |
| `x3dh.py` | **Daniel 5** | Tu sesión (Daniel 7) y las pruebas de la sesión de Juan (Juan 9) | Maestro, 5.4 |
| `fingerprint.py` | **Daniel 6** | Santiago (`/safety`, Santiago 10 y Común 3) | Maestro, 5.7 |
| `session.py` | **Daniel 8** | Santiago (clientes reales, Santiago 13) y Juan (espejo y comparación, Juan 10 y Juan 11) | Maestro, 5.6 |
| `mitm.py` | **Daniel 9** | Santiago (`--evil swap-bundle`, Santiago 16) y Juan (`test_mitm.py`, Juan 12) | Maestro, 5.12 |

Los pasos en negrita son **entregas que otro espera** (tabla de la sección 9.3 del maestro): cuando una esté en `main`, avisas en el grupo, y si ves que se va a demorar, avisas a quien la espera.

**El código de Santiago usa tus módulos.** Santiago adelantó sus pasos (sección 9.6 del maestro), y su código importa lo tuyo con los nombres del contrato: `errors` (las excepciones), `encoding` (`b64e`, `b64d`, `u32` y `read_u32`), `keys` (las cuatro clases, con `PreKeyStore()` creado sin argumentos), `fingerprint` (`safety_number` y `format_safety_number`), `session` (`Session` en los clientes y en el atacante, `WireMessage` en los clientes y en la escena del intermediario) y, solo con `--evil swap-bundle`, `mitm.FakeIdentity` (sección 12). Si una firma tuya tiene que cambiar, lo hablas antes con Santiago, porque cambia también su código.

## 4. Lo que recibes de los demás

| Paso | De quién | Qué | Lo necesitas para |
|---|---|---|---|
| Santiago 1 | Santiago | El repositorio con su esqueleto e `install.ps1` | Empezar (Daniel 1) |
| Juan 3 | Juan | `conftest.py`, `test_primitives.py` y `test_encoding.py` | Cerrar las primitivas (Daniel 3) |
| Juan 4 | Juan | `envelope.py`, con `Header` | `session.py` usa `Header` (Daniel 7) |
| Juan 5 | Juan | `test_keys.py`, `test_x3dh.py` y `test_fingerprint.py` | El llavero, X3DH y los números (Daniel 4 a Daniel 6) |
| Juan 6 | Juan | `ratchet.py`, con sus pruebas básicas | `session.py` (Daniel 7) |
| Juan 9 | Juan | `test_session.py`, escrito contigo | Cerrar la sesión (Daniel 8) |
| Juan 12 | Juan | `test_mitm.py` | Cerrar el intermediario (Daniel 12) |

## 5. `errors.py`

Se pensó para escribirlo completo en la sesión de contrato (paso Común 1), porque todos lo importan; llegó a `main` antes, con el resto de tus módulos. Es corto y se da entero:

```python
# e2echat/errors.py
# Exceptions shared by every module. The core raises; the client decides.


class E2EChatError(Exception):
    """Base class of every error raised by e2echat."""


class EncodingError(E2EChatError):
    """Malformed bytes: wrong length, wrong prefix, bad base64 or a null DH output."""


class SignatureError(E2EChatError):
    """A signature does not verify, or its key or length is wrong."""


class UnknownPreKeyError(E2EChatError):
    """The referenced prekey does not exist: consumed, never created or from another store."""


class DecryptionError(E2EChatError):
    """The AEAD tag does not verify."""


class TooManySkippedError(E2EChatError):
    """A header asks to store more skipped message keys than allowed."""


class ProtocolError(E2EChatError):
    """A message or a call does not follow the contract."""
```

## 6. `primitives.py`

**Regla de oro: es el único archivo del proyecto que importa `cryptography`.** Juan tiene una prueba que lo comprueba (`test_only_primitives_imports_cryptography`). Las firmas exactas están en la sección 5.1 del maestro.

**Importaciones** (comprobadas con la 50.0.2):

```python
import hashlib

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from e2echat.errors import DecryptionError, EncodingError, SignatureError
```

**Cada función**, con la llamada a la biblioteca y lo que hay que vigilar:

| Función | Llamada | Cuidado |
|---|---|---|
| `generate_dh()` | `X25519PrivateKey.generate()` | |
| `public_bytes(k)` | `k.public_key().public_bytes_raw()` | Sirve para X25519 y Ed25519; siempre $32$ bytes. |
| `private_bytes(k)` | `k.private_bytes_raw()` | Solo para `to_dict`. Sirve para los dos tipos. |
| `load_dh_private(data)` | `X25519PrivateKey.from_private_bytes(data)` | Con longitud distinta de $32$ la biblioteca lanza `ValueError`: tradúcelo a `EncodingError`. |
| `load_signing_private(data)` | `Ed25519PrivateKey.from_private_bytes(data)` | Igual. |
| `dh(k, pub)` | `k.exchange(X25519PublicKey.from_public_bytes(pub))` | Comprueba antes que `pub` tenga $32$ bytes. Con una pública nula (o de orden pequeño) la biblioteca lanza `ValueError("Error computing shared key")`: tradúcelo a `EncodingError`. |
| `encode_pk(pub)` | `CURVE_TYPE + pub` | `EncodingError` si `pub` no tiene $32$ bytes. |
| `decode_pk(data)` | `data[1:]` | `EncodingError` si no son $33$ bytes o el primero no es `0x05`. |
| `generate_signing_key()` | `Ed25519PrivateKey.generate()` | |
| `sign(k, msg)` | `k.sign(msg)` | $64$ bytes. |
| `verify(pub, sig, msg)` | `Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)` | `InvalidSignature` y `ValueError` (clave o firma de longitud mala) se traducen a `SignatureError`: **cualquier fallo de verificación es `SignatureError`**. |
| `hkdf_sha256(ikm, salt, info, length)` | `HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)` | El primer argumento es el material, el segundo la sal. Nunca pases `salt=None`: el proyecto siempre da la sal explícita. |
| `hmac_sha256(key, data)` | `h = hmac.HMAC(key, hashes.SHA256())`, `h.update(data)`, `h.finalize()` | $32$ bytes. |
| `aead_encrypt(key, nonce, pt, ad)` | `AESGCM(key).encrypt(nonce, pt, ad)` | Comprueba clave de $32$ y nonce de $12$; la salida mide $\lvert pt \rvert + 16$. |
| `aead_decrypt(key, nonce, ct, ad)` | `AESGCM(key).decrypt(nonce, ct, ad)` | `InvalidTag` se traduce a `DecryptionError`. |
| `sha512(data)` | `hashlib.sha512(data).digest()` | $64$ bytes. |

`KEY_LEN = 32` y `CURVE_TYPE = b"\x05"` van como constantes al principio del archivo.

**Cómo comprobarlo a mano antes de que lleguen las pruebas.** Con los vectores que usará Juan (todos verificados en el computador de Eve):

| Vector | Entrada | Salida esperada |
|---|---|---|
| X25519, RFC 7748, sección 6.1 | Privada de Alice `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a` | Pública `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a` |
| | Privada de Bob `5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb` | Pública `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f` |
| | `dh` en los dos sentidos | `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742` |
| Ed25519, RFC 8032, sección 7.1, prueba 1 | Secreta `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`, mensaje vacío | Pública `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`; firma `e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b` |
| HKDF, RFC 5869, A.1 | Material `0x0b` repetido $22$ veces, sal `000102...0c`, info `f0f1...f9`, $42$ bytes | `3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865` |
| HMAC-SHA-256, RFC 4231, caso 2 | Clave `Jefe`, mensaje `what do ya want for nothing?` | `5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843` |
| SHA-512 | `abc` | `ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f` |

En la consola de Python del entorno (`.venv\Scripts\python`), por ejemplo: `from e2echat.primitives import *`, después `k = load_dh_private(bytes.fromhex("7707..."))` y `public_bytes(k).hex()`.

## 7. `encoding.py`

Ayudas de formato que usan todos los módulos. Solo biblioteca estándar (`base64`, `binascii`).

| Función | Implementación | Errores |
|---|---|---|
| `b64e(data: bytes) -> str` | `base64.b64encode(data).decode("ascii")` | |
| `b64d(text: str) -> bytes` | `base64.b64decode(text, validate=True)` | Texto que no es base64 válido, o que no es `str`: `EncodingError`. |
| `u16(n: int) -> bytes` | `n.to_bytes(2, "big")` | Negativo o mayor que $2^{16} - 1$: `EncodingError`. |
| `u32(n: int) -> bytes` | `n.to_bytes(4, "big")` | Negativo o mayor que $2^{32} - 1$: `EncodingError`. |
| `read_u32(data: bytes, offset: int) -> int` | `int.from_bytes(data[offset:offset + 4], "big")` | Si quedan menos de $4$ bytes desde `offset`: `EncodingError`. |

Comprobación rápida: `u32(1) == b"\x00\x00\x00\x01"` y `read_u32(u32(70000), 0) == 70000`.

## 8. `keys.py`

Las clases y sus firmas están en la sección 5.3 del maestro. Lo que hace cada método:

**`IdentityPublicKey`** (inmutable):

- `to_bytes()`: `encode_pk(self.dh) + self.sig`, $65$ bytes. Es la identidad que entra en $AD$ y en los números de seguridad.
- `verify_binding()`: `verify(self.sig, self.binding_signature, encode_pk(self.dh))`. Es la desviación D1: impide que Eve empareje la clave de firma de Bob con una clave de Diffie-Hellman suya.
- `to_dict()`: `{"dh": b64e(...), "sig": b64e(...), "binding_signature": b64e(...)}`.
- `from_dict(data)`: decodifica y comprueba longitudes ($32$, $32$ y $64$). Una clave que falta (`KeyError`) o una longitud mala lanzan `EncodingError`. No verifica la firma: eso lo decide quien la usa.

**`IdentityKeyPair`**:

- `generate()`: `dh_private = generate_dh()`, `sig_private = generate_signing_key()` y `binding_signature = sign(sig_private, encode_pk(public_bytes(dh_private)))`.
- `public()`: arma la `IdentityPublicKey` con las dos públicas y la firma.
- `to_dict()`: `{"dh_private", "sig_private", "binding_signature"}` en base64, con `private_bytes`. **Lleva las privadas**: solo va al archivo de estado del dueño.
- `from_dict(data)`: carga con `load_dh_private` y `load_signing_private` y llama a `self.public().verify_binding()` para detectar un archivo corrupto.

**`PreKeyBundle`** (inmutable; lo arma Eve con lo registrado y lo lee el cliente):

- `verify()`: primero `self.identity.verify_binding()`, después `verify(self.identity.sig, self.signed_prekey_signature, encode_pk(self.signed_prekey))`. Además, `one_time_prekey_id` y `one_time_prekey` son los dos `None` o ninguno (si no, `EncodingError`).
- `to_dict()` y `from_dict()`: la forma de la tabla de la sección 5.8 del maestro:

```json
{
  "user": "bob",
  "identity": {"dh": "...", "sig": "...", "binding_signature": "..."},
  "signed_prekey": {"id": 1, "public": "...", "signature": "..."},
  "one_time_prekey": {"id": 17, "public": "..."}
}
```

con `"one_time_prekey": null` cuando Eve ya no tiene preclaves de un solo uso.

**`PreKeyStore`** (las privadas de las preclaves; solo vive en el computador del dueño). Se crea sin argumentos y vacío, `PreKeyStore()`, como ya lo crea el cliente de Santiago. Estado interno sugerido:

| Atributo | Tipo | Contenido |
|---|---|---|
| `_signed` | `dict[int, tuple[X25519PrivateKey, bytes]]` | Cada preclave firmada con su firma. |
| `_current_signed_id` | `int \| None` | La vigente. |
| `_one_time` | `dict[int, X25519PrivateKey]` | Las preclaves de un solo uso sin consumir. |
| `_next_signed_id`, `_next_one_time_id` | `int` | Contadores; empiezan en $1$ y **nunca retroceden**. |

- `new_signed_prekey(identity)`: genera el par, firma `encode_pk(public)` con `identity.sig_private`, lo guarda, lo marca como vigente y devuelve `(id, public, signature)`. En el proyecto la preclave firmada no se rota: se crea una al registrarse y las anteriores, si hubiera, se conservan.
- `current_signed_prekey_id()` y `public_signed_prekey()`: el identificador y `(id, public, signature)` de la vigente; `UnknownPreKeyError` si no hay ninguna.
- `new_one_time_prekeys(count)`: crea `count` pares con identificadores consecutivos y devuelve la lista `(id, public)`.
- `public_one_time_prekeys()`: todas las sin consumir, ordenadas por identificador. El cliente las sube al registrarse de nuevo, por ejemplo si Eve se reinició.
- `signed_prekey(id)` y `one_time_prekey(id)`: devuelven la privada **sin borrarla**; `UnknownPreKeyError` si no existe.
- `consume_one_time_prekey(id)`: la borra para siempre; una segunda llamada lanza `UnknownPreKeyError`.
- `one_time_prekey_count()`.
- `to_dict()`: listas, no diccionarios con claves enteras, porque JSON solo admite claves de texto:

```json
{
  "next_signed_id": 2, "next_one_time_id": 21, "current_signed_id": 1,
  "signed": [{"id": 1, "private": "...", "signature": "..."}],
  "one_time": [{"id": 3, "private": "..."}, {"id": 4, "private": "..."}]
}
```

**Comprobación a mano**: genera una identidad y un almacén, crea la preclave firmada y cinco de un solo uso, arma un `PreKeyBundle` con la tercera y comprueba que `verify()` pasa; cambia un byte de `signed_prekey` y comprueba que lanza `SignatureError`.

## 9. `x3dh.py`

Las firmas y las constantes están en la sección 5.4 del maestro, y el algoritmo, paso a paso, en su sección 6.2. Aquí va el orden exacto de los cálculos, que es donde suelen estar los errores.

**Funciones auxiliares**:

- `kdf_x3dh(dh_outputs)`: `hkdf_sha256(X3DH_F + b"".join(dh_outputs), X3DH_SALT, X3DH_INFO, 32)`. El material es $F \parallel DH_1 \parallel DH_2 \parallel DH_3 \parallel DH_4$ con $F$ igual a `0xFF` repetido $32$ veces; la sal, $32$ bytes nulos.
- `associated_data(initiator, responder)`: `initiator.to_bytes() + responder.to_bytes()`, $130$ bytes, **siempre la identidad de Alice primero**, del lado que sea.

**`x3dh_initiate(identity, bundle)`**, el lado de Alice:

1. `bundle.verify()`; si falla, la `SignatureError` sube tal cual y no se calcula nada.
2. `ek = generate_dh()`.
3. Los Diffie-Hellman, en este orden:

| Salida | Privada | Pública |
|---|---|---|
| $DH_1$ | `identity.dh_private` | `bundle.signed_prekey` |
| $DH_2$ | `ek` | `bundle.identity.dh` |
| $DH_3$ | `ek` | `bundle.signed_prekey` |
| $DH_4$, solo si hay preclave de un solo uso | `ek` | `bundle.one_time_prekey` |

4. `sk = kdf_x3dh([dh1, dh2, dh3])` o con `dh4` al final.
5. `ad = associated_data(identity.public(), bundle.identity)`.
6. `header = InitialHeader(identity.public(), public_bytes(ek), bundle.signed_prekey_id, bundle.one_time_prekey_id)`.
7. Suelta `ek` y la lista de salidas (`del`), por la desviación D5, y devuelve `(sk, ad, header)`.

**`x3dh_respond(identity, store, header)`**, el lado de Bob:

1. `header.identity.verify_binding()`.
2. `spk = store.signed_prekey(header.signed_prekey_id)` y, si `header.one_time_prekey_id` no es `None`, `opk = store.one_time_prekey(...)`. Si falta alguna, la `UnknownPreKeyError` sube: es una repetición o un mensaje demasiado viejo.
3. Los mismos Diffie-Hellman con los papeles cambiados:

| Salida | Privada | Pública |
|---|---|---|
| $DH_1$ | `spk` | `header.identity.dh` |
| $DH_2$ | `identity.dh_private` | `header.ephemeral_key` |
| $DH_3$ | `spk` | `header.ephemeral_key` |
| $DH_4$ | `opk` | `header.ephemeral_key` |

4. `sk = kdf_x3dh(...)` y `ad = associated_data(header.identity, identity.public())`.
5. Devuelve `(sk, ad)`. **No consume la preclave de un solo uso**: lo hace `Session.accept` solo si el primer mensaje descifra (sección 3.4 de X3DH).

**`InitialHeader.to_dict()`**: la forma del ejemplo de la sección 5.8 del maestro, con la identidad aplanada:

```json
{"identity_dh": "...", "identity_sig": "...", "binding_signature": "...",
 "ephemeral_key": "...", "signed_prekey_id": 1, "one_time_prekey_id": 17}
```

con `"one_time_prekey_id": null` si el paquete no traía preclave de un solo uso. `from_dict` es la inversa y lanza `EncodingError` si falta un campo.

**Comprobación a mano**: Bob con identidad, almacén y paquete; Alice llama a `x3dh_initiate` y Bob a `x3dh_respond` con el encabezado; las dos $SK$ coinciden, con y sin preclave de un solo uso, y las dos $AD$ también.

## 10. `session.py`

Es la pieza que une tu X3DH con el `DoubleRatchet` de Juan, según la sección 7.1 del doble trinquete. Las firmas están en la sección 5.6 del maestro, y el diseño de los mensajes desordenados, en su sección 6.4. Importa `Header` de `envelope.py` y `DoubleRatchet` de `ratchet.py`, los dos de Juan.

**Estado de una sesión**:

| Atributo | Contenido |
|---|---|
| `ratchet` | El `DoubleRatchet`. Lo leen el espejo del atacante y la orden `/state`. |
| `ad` | Los $130$ bytes de $AD$. |
| `peer` | La `IdentityPublicKey` del otro, la que entró en X3DH. |
| `pending_initial` | El `InitialHeader` que Alice adjunta a sus mensajes hasta recibir la primera respuesta; `None` en Bob y en Alice después. |
| `initial_ek` | La $EK_A$ con que se creó la sesión: en Bob, la del mensaje aceptado; en Alice, la suya. |

**`WireMessage`**: `to_dict()` da `{"initial": initial.to_dict() o None, "header": b64e(header.to_bytes()), "ciphertext": b64e(ciphertext)}` y `from_dict()` es la inversa, con `Header.from_bytes`.

**`Session.start(me, bundle)`**, Alice:

1. `sk, ad, initial = x3dh_initiate(me, bundle)`.
2. `ratchet = DoubleRatchet.init_alice(sk, bundle.signed_prekey)`: la preclave firmada de Bob es su primer par de trinquete.
3. Guarda `peer = bundle.identity`, `pending_initial = initial` e `initial_ek = initial.ephemeral_key`.

**`encrypt(plaintext)`**: `header, ct = self.ratchet.encrypt(plaintext, self.ad)` y devuelve `WireMessage(self.pending_initial, header, ct)`. Así, **cada mensaje de Alice lleva el encabezado inicial hasta que Bob responde**: si el primero se pierde, cualquiera de los siguientes crea la sesión.

**`Session.accept(me, store, message)`**, Bob:

1. Si `message.initial` es `None`, lanza `ProtocolError`.
2. `sk, ad = x3dh_respond(me, store, message.initial)`.
3. `ratchet = DoubleRatchet.init_bob(sk, store.signed_prekey(message.initial.signed_prekey_id))`.
4. `plaintext = ratchet.decrypt(message.header, message.ciphertext, ad)`. Si lanza `DecryptionError`, se propaga, y $SK$ se pierde con la función: no se ha borrado nada.
5. **Solo ahora**, si había preclave de un solo uso, `store.consume_one_time_prekey(id)`.
6. Devuelve la sesión (`peer = message.initial.identity`, `initial_ek = message.initial.ephemeral_key`, sin `pending_initial`) y el texto plano.

**`decrypt(message)`**: `plaintext = self.ratchet.decrypt(message.header, message.ciphertext, self.ad)` y, si tuvo éxito, `self.pending_initial = None` (Alice ya recibió respuesta). Ignora el `initial` que traiga el mensaje: decidir si hace falta `accept` es del cliente, con la regla de la sección 5.6 del maestro.

**`matches_initial(initial)`**: verdadero si `initial.ephemeral_key == self.initial_ek` y `initial.identity == self.peer`. Con eso el cliente reconoce los mensajes A2 y A3, que repiten el encabezado de A1, y no vuelve a ejecutar X3DH (que fallaría, porque la preclave de un solo uso ya se consumió).

**`peer_identity()`** devuelve `peer`. **`to_dict()`**:

```json
{"version": 1, "peer": "<IdentityPublicKey.to_dict()>", "ad": "...",
 "initial_ek": "...", "pending_initial": "<InitialHeader.to_dict() o null>",
 "ratchet": "<DoubleRatchet.to_dict()>"}
```

**Los casos que tiene que aguantar** (son las pruebas de Juan en `test_session.py`):

- Alice envía A1, A2 y A3 con Bob desconectado, y Bob los recibe en cualquiera de los seis órdenes. Si A2 llega primero, `accept` con A2 funciona: el trinquete guarda la clave de A1 como saltada.
- Un primer mensaje alterado: `accept` lanza `DecryptionError` y la preclave de un solo uso **sigue** en el almacén.
- El mismo primer mensaje aceptado dos veces con `accept`: la segunda lanza `UnknownPreKeyError`.
- Después de la primera respuesta de Bob, los mensajes de Alice ya no llevan `initial`.

Que Alice y Bob inicien sesión a la vez no cambia la sesión: lo resuelve el cliente, que guarda varias sesiones por contacto y se queda con la que descifra (regla de la sección 5.6 del maestro, desde la versión 2 del contrato). De `Session` solo pide lo que ya da: `matches_initial` y un `decrypt` transaccional, que la deja intacta cuando el mensaje es de otra sesión. En la demostración solo inicia Alice.

**Mientras no está `ratchet.py`** (paso Juan 6), escribes la sesión contra el contrato y la pruebas en cuanto llegue el trinquete de verdad.

## 11. `fingerprint.py`

El algoritmo de libsignal, con las constantes de la sección 5.7 del maestro y la explicación de su sección 6.6.

**`fingerprint(stable_id, identity, iterations=ITERATIONS)`**:

1. $H_0 = \mathrm{SHA\text{-}512}\left(\texttt{0x0000} \parallel K \parallel u \parallel K\right)$, con $K$ la identidad en bytes y $u$ el identificador estable: `h = sha512(VERSION + identity + stable_id + identity)`.
2. $H_i = \mathrm{SHA\text{-}512}\left(H_{i - 1} \parallel K\right)$ para $i = 1, \dots, 5199$: un bucle de `iterations - 1` vueltas con `h = sha512(h + identity)`. En total son $5200$ evaluaciones.
3. De los primeros $30$ bytes de `h`, seis bloques de $5$: cada uno, `int.from_bytes(bloque, "big") % 100000`, escrito con `f"{v:05d}"`. Se concatenan: $30$ cifras.

**`safety_number(local_id, local_identity, remote_id, remote_identity)`**: calcula las dos huellas con `id.encode("utf-8")` como identificador estable y devuelve las dos concatenadas, **la menor primero** (como cadenas de igual longitud, la comparación de texto basta). Así Alice y Bob ven el mismo número. **`format_safety_number(number)`**: doce grupos de cinco cifras separados por espacios.

**El vector de libsignal** (prueba `fingerprint_test_v1`, reproducido en el computador de Eve): identidades de $33$ bytes `0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868` con el identificador `+14152222222` y `05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b` con `+14153333333`; el número de seguridad es `300354477692869396892869876765458257569162576843440918079131`. Como la función recibe la identidad como bytes, el vector se usa tal cual, aunque nuestras identidades tengan $65$ bytes.

## 12. `mitm.py`

La identidad falsa con que Eve se hace pasar por Bob en la escena del intermediario (secciones 5.12 y 6.6 del maestro). Usa solo `keys`, `x3dh` y `session`; el servidor de Santiago la llama.

**`FakeIdentity(impersonated_user, one_time_prekeys=20)`**:

1. Guarda el nombre suplantado, crea `IdentityKeyPair.generate()`, un `PreKeyStore` con una preclave firmada y `one_time_prekeys` de un solo uso, y un diccionario vacío de sesiones por remitente.
2. Lleva aparte el conjunto de preclaves de un solo uso **ya entregadas**, para no repartir dos veces la misma.

**`public_identity()`**: la identidad pública falsa.

**`bundle()`**: un `PreKeyBundle` con `user_id` igual al nombre de la víctima, la identidad falsa, la preclave firmada vigente y la primera preclave de un solo uso no entregada (si se acaban, crea otras $20$). Lo firma todo la identidad falsa, de modo que **`verify()` pasa**: Alice no tiene cómo notarlo. La privada no se consume aquí; la consume `Session.accept` en `read`.

**`read(sender, message)`**: si no hay sesión con `sender`, o el mensaje trae un `initial` que no coincide, la crea con `Session.accept(self.identity, self.store, message)`; si no, `self.sessions[sender].decrypt(message)`. Devuelve el texto plano en bytes. Las excepciones suben: el servidor las escribe en su terminal, sin evento, y sigue.

**Lo que hace Santiago con ella**, ya escrito en `server.py` (paso Santiago 16): en modo `--evil swap-bundle`, Eve crea una sola `FakeIdentity(victim)` al arrancar. Cuando alguien que no es la víctima pide su paquete, le entrega `bundle()` (con `to_dict()`, y registra su `one_time_prekey_id`); cuando pide su identidad, `public_identity()`. Cuando llega un mensaje para la víctima de quien recibió el paquete falso, Eve lo lee con `read(sender, WireMessage.from_dict(...))`, registra un evento `mitm_read` con el texto y no se lo entrega a Bob. Después, Alice y Bob comparan sus números de seguridad: el de Alice usa la identidad falsa (la de su sesión) y el de Bob la real de Alice, y no coinciden.

## 13. Tus pasos en orden

Los pasos van en orden, pero sin fechas: puedes hacerlos de seguido, a tu ritmo. Solo obliga a esperar la columna «Necesita antes»: un paso que necesita algo de otro no se cierra hasta que eso está en `main`, y mientras tanto puedes adelantar el siguiente contra el contrato. Los pasos «Común» se hacen entre los tres (sección 9.1 del maestro); las entregas que otro espera van en negrita.

| Paso | Qué haces | Necesita antes | Termina con |
|---|---|---|---|
| Daniel 1 | Preparas tu computador (sección 2) | El repositorio (Santiago 1) | `pytest` corre en tu computador |
| Daniel 2 | Lees X3DH entera (secciones 1 a 4) y las secciones 3.3 y 7.1 del doble trinquete (sección 2, punto 6) | | Puedes explicar los cuatro Diffie-Hellman en la pizarra |
| Común 1 | Sesión de contrato. Como el código llegó antes, la hace Santiago solo, con tu visto bueno y el de Juan: repasa la sección 5 del maestro contra el código de `main`, confirma las cuatro diferencias de tus módulos (sección 9.6 del maestro) y pasa a `prekey_id`, como en el contrato, el argumento de tres métodos de `PreKeyStore` (sección 5.3). **Hecho el 10 de diciembre de 2026** | Lo que prepara Santiago (Santiago 3) | Contrato confirmado (versión 1) |
| Común 2 | Reunión con el profesor. **Se dio por terminado el 15 de diciembre de 2026** | Común 1 | |
| Daniel 3 | `primitives.py` y `encoding.py`, hasta que pasen `test_primitives.py` y `test_encoding.py` | Las pruebas de Juan (Juan 3) | **Primitivas y `encoding` en `main`** |
| Daniel 4 | `keys.py`: `IdentityPublicKey`, `IdentityKeyPair`, `PreKeyBundle`, `PreKeyStore` y todos los `to_dict` y `from_dict` | Daniel 3 y `test_keys.py` (Juan 5) | **`keys` en `main`**, con `test_keys.py` en verde |
| Daniel 5 | `x3dh.py`: constantes, `kdf_x3dh`, `associated_data`, `InitialHeader`, `x3dh_initiate` y `x3dh_respond`, hasta que pase `test_x3dh.py` | Daniel 4 y `test_x3dh.py` (Juan 5) | **`x3dh` en `main`** |
| Daniel 6 | `fingerprint.py`, con el vector de libsignal | `test_fingerprint.py` (Juan 5) | **`fingerprint` en `main`** |
| Daniel 7 | `session.py`: `WireMessage`, `start`, `encrypt`, `accept`, `decrypt`, `matches_initial`, `to_dict` y `from_dict`; prueba a mano en un proceso: Alice y Bob conversan con X3DH y el doble trinquete reales | Daniel 5, el sobre (Juan 4) y el trinquete (Juan 6) | La conversación en un proceso funciona |
| Común 3 | Primer ensayo de red con Santiago y Juan, en el hotspot y con la sesión real, que los clientes usan desde Santiago 13: llevas tu portátil (sección 14) y corres `pytest` entero en él. **Hecho el 14 de diciembre de 2026** | Daniel 6 y los clientes con la sesión real (Santiago 13) | Tu portátil habla con Eve y `pytest` pasa entero en él |
| Daniel 8 | Con Juan (su paso Juan 9), `test_session.py` en verde | Daniel 7 | **`session` en `main`**; con Común 3, el hito 2 |
| Daniel 9 | `mitm.py` | Daniel 8 | **`mitm` en `main`** |
| Daniel 10 | Con Santiago, repasas el guion en un solo computador con la sesión real, que los clientes usan desde Santiago 13. **Hecho el 15 de diciembre de 2026** | Los clientes con la sesión real (Santiago 13) | Alice y Bob conversan con criptografía real |
| Daniel 11 | Revisas el `mirror.py` y el `baselines.py` de Juan; arreglas lo que salga de la integración. **Se dio por terminado el 15 de diciembre de 2026** | El espejo y la comparación (Juan 10 y Juan 11) | |
| Daniel 12 | `test_mitm.py` de Juan en verde; la escena del intermediario en un computador con Santiago. **Hecho el 15 de diciembre de 2026** | Daniel 9, `test_mitm.py` (Juan 12) y `swap-bundle` (Santiago 16) | |
| Daniel 13 | Revisas el panel de Santiago; corriges lo que encuentren las pruebas de Eve y de los clientes. **Se dio por terminado el 15 de diciembre de 2026: el panel lo revisa Santiago (Santiago 17)** | El panel, fase 1 (Santiago 16), y las pruebas de Juan (Juan 13 y Juan 14) | |
| Común 4 | Primer ensayo completo en los tres computadores, como Alice. **Hecho el 14 de diciembre de 2026** | Daniel 10 y Daniel 12 | |
| Común 5 | Segundo ensayo; ayudas con el video de respaldo. **Hecho el 15 de diciembre de 2026; el video no hizo falta** | Común 4 | |
| Común 6 | **Congelamiento del núcleo**: desde aquí solo se corrigen errores. **Se dio por terminado el 15 de diciembre de 2026** | Común 5 | Demostración completa en los tres computadores |
| Daniel 14 | Sección 3 del informe (X3DH y números de seguridad) y tu parte de la discusión (desviaciones D1 y D4). **Se dio por terminado el 15 de diciembre de 2026: el informe completo lo escribe Santiago (Santiago 18)** | | Borrador de tu sección |
| Daniel 15 | Armas el documento final con las secciones de los tres; tus diapositivas del problema 1. **Se dio por terminado el 15 de diciembre de 2026: el documento final y las diapositivas los hace Santiago (Santiago 18)** | Daniel 14 y las secciones de Juan (Juan 16) y de Santiago (Santiago 18) | Informe completo |
| Común 7 | Ensayo en el salón, si se puede. **Se dio por terminado el 15 de diciembre de 2026** | Común 6 | |
| Común 8 | Dos ensayos cronometrados; en el segundo presentas los problemas 2 y 3. **Se dio por terminado el 15 de diciembre de 2026** | Daniel 15 | |
| Común 9 | Entrega. **Se dio por terminado el 15 de diciembre de 2026** | Común 8 | |

## 14. Tu papel en la demostración: Alice

El guion completo está en la sección 8.2 del maestro, y los textos exactos, en `demo/guion.json` (sección 5.16 del maestro). Tenlos impresos o en una ventana aparte.

**Antes de empezar**, en tu portátil y conectado al hotspot:

1. Comprueba que llegas a Eve, con la dirección que te dé Santiago:

```powershell
Test-NetConnection 192.168.x.y -Port 8765
```

Tiene que decir `TcpTestSucceeded : True`. En macOS o Linux, `nc -vz 192.168.x.y 8765`.

2. Aparta los estados del último ensayo, `state` y `state-mitm`, para que las dos escenas empiecen con estado nuevo. Si quedara un `state-mitm` viejo, en la escena del intermediario ya tendrías sesión con Bob, no pedirías su paquete y Eve no podría suplantarlo.

```powershell
$hhmm = Get-Date -Format "HHmm"; foreach ($folder in "state", "state-mitm") { if (Test-Path $folder) { Rename-Item $folder "$folder-$hhmm" } }
```

3. Regístrate una vez con la Eve de la demostración: conéctate y sal con `/quit`.

```powershell
.venv\Scripts\python -m e2echat.client alice --server ws://192.168.x.y:8765
```

**Muy importante: no envíes ningún mensaje de prueba con esa Eve.** Eve pierde el séptimo mensaje que recibe (`--drop 7`), que tiene que ser A5.

**Durante la demostración** (los números son los pasos de la sección 8.2 del maestro):

| Paso | Qué haces |
|---|---|
| 1 | Te conectas, `/chat bob` y envías A1, A2 y A3, leyéndolos en voz alta. Bob está desconectado. |
| 2 | Recibes B1 y B2. |
| 3 | Envías A4, A5 y A6. |
| 4 a 6 | Esperas el robo; recibes B3 y B4 y respondes A7. |
| 7 | Recibes B5, envías A8 y recibes B6. |
| 9 | Escena del intermediario, con estado nuevo: `.venv\Scripts\python -m e2echat.client alice --server ws://192.168.x.y:8765 --state-dir state-mitm`, después `/chat bob`, «Hola Bob» y `/safety bob`. Lees tus cifras en voz alta, frente a Bob. |

## 15. Informe y presentación

**Desde el 15 de diciembre de 2026, el informe completo y las diapositivas los hace Santiago (Santiago 18)**: lo que sigue queda como lo que debe cubrir la sección de tu componente y lo que presentas.

**Tu sección del informe** (sección 10.1 del maestro), la 3, *X3DH y números de seguridad*:

- las claves de cada parte y para qué sirve cada una, con la desviación D1;
- el cálculo de $SK$ y el papel de cada $DH_i$: $DH_1$ y $DH_2$ dan la autenticación mutua, $DH_3$ y $DH_4$ el secreto hacia adelante (sección 3.3 de X3DH);
- la firma de la preclave y el ataque que evita (sección 4.5 de X3DH);
- qué pasa sin preclave de un solo uso: la repetición y el primer mensaje expuesto (secciones 4.2 y 4.6 de X3DH);
- la negabilidad (sección 4.4 de X3DH);
- el intermediario que solo detectan los números de seguridad, con la escena de la demostración;
- la desviación D4 (el byte `0x05`).

Además **armas el documento final**: reúnes las secciones de los tres, unificas notación y referencias y revisas que cada remisión a las notas del curso use la numeración del PDF.

**Tu bloque de la presentación** (sección 10.3 del maestro), el problema 1: X3DH en un dibujo con los cuatro Diffie-Hellman, por qué Bob puede estar desconectado, la firma y los números de seguridad. En el ensayo rotado presentas los problemas 2 y 3 de Juan, así que tienes que entender su trinquete.

## 16. Preguntas que te pueden hacer

Con la respuesta en una línea; el desarrollo está en la sección 10.4 del maestro.

| Pregunta | Por dónde va la respuesta |
|---|---|
| ¿Por qué no firmar cada mensaje? | Pierde negabilidad, agranda los mensajes y empeora el daño si se rompe la firma (sección 4.5 de X3DH). |
| ¿Qué pasa si se acaban las preclaves de un solo uso? | Tres Diffie-Hellman en vez de cuatro: el primer mensaje se puede repetir y queda expuesto si más tarde caen $IK_B$ y la $SPK$. |
| ¿Por qué no usar el secreto de Diffie-Hellman como clave? | No es uniforme; la KDF lo arregla (Proposición 152 y Observación 265 de las notas). |
| ¿Por qué dos claves de identidad? | Desviación D1: Ed25519 en vez de XEdDSA, con la firma de vinculación. |
| ¿Por qué $5200$ vueltas de SHA-512? | Encarecen buscar una identidad falsa con las mismas cifras. |
| ¿Por qué el byte `0x05` y los $32$ bytes `0xFF`? | Compatibilidad con libsignal (D4) y separación de dominios de la especificación. |
| ¿Qué pasa si Bob recibe dos veces el primer mensaje? | La segunda vez su preclave de un solo uso ya no existe: `UnknownPreKeyError`. Si la sesión ya existe, `matches_initial` lo reconoce y no se repite X3DH. |

## 17. Lista de verificación

- [ ] `errors.py` en `main`, porque todos lo importan.
- [ ] Ningún archivo, salvo `primitives.py`, importa `cryptography`.
- [ ] `test_primitives.py`, `test_encoding.py`, `test_keys.py`, `test_x3dh.py`, `test_fingerprint.py`, `test_session.py` y `test_mitm.py` en verde.
- [ ] Las privadas efímeras y las salidas $DH_i$ se sueltan al terminar X3DH.
- [ ] La preclave de un solo uso se consume solo tras descifrar el primer mensaje.
- [ ] El vector de libsignal reproduce el número de seguridad.
- [ ] `ruff check .` sin avisos en tus archivos.
- [ ] Revisaste los *pull requests* del trinquete, el espejo y la comparación.
- [ ] Probaste la conexión a Eve desde tu portátil en el hotspot.
