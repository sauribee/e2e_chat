# Guion del orador

Qué dice cada uno en cada lámina de `Presentación - Chat_E2E.pdf`, el 16 de diciembre de 2026. Son $10$ minutos de diapositivas antes de los $15$ de demostración en vivo. El orden sigue los bloques de la sección 10.3 del plan maestro: Santiago abre y cierra la parte teórica, Daniel presenta X3DH y Juan los dos trinquetes. Los tiempos son orientativos; lo que importa es llegar a la lámina 10 hacia el minuto $9$.

| Lámina | Presenta | Tiempo | Acumulado |
|---|---|---|---|
| 1. Portada | Santiago | 0:15 | 0:15 |
| 2. El problema: Eve en medio | Santiago | 1:00 | 1:15 |
| 3. X3DH paso a paso | Daniel | 1:30 | 2:45 |
| 4. Qué impide cada pieza de X3DH | Daniel | 1:00 | 3:45 |
| 5. Trinquete simétrico | Juan | 1:00 | 4:45 |
| 6. Trinquete de Diffie-Hellman | Juan | 1:00 | 5:45 |
| 7. Qué lee Eve después del robo | Juan | 1:00 | 6:45 |
| 8. Tres computadores | Santiago | 0:45 | 7:30 |
| 9. Implementación | Santiago | 1:15 | 8:45 |
| 10. La demostración | Santiago | 0:45 | 9:30 |
| 11. Límites | Los tres | 0:30 | 10:00 |

La lámina 11 puede quedar para después de la demostración, como cierre.

## 1. Portada (Santiago, 0:15)

- Presenta al grupo y el proyecto: un chat cifrado de extremo a extremo como el de Signal, hecho desde las primitivas.
- Anuncia el plan: diez minutos de teoría e implementación y después la demostración en vivo en tres computadores.

## 2. El problema: Eve en medio (Santiago, 1:00)

- Todo mensaje pasa por el servidor, como las cartas por un cartero. Aquí el cartero es Eve, y Eve es el adversario: guarda, graba y puede mentir.
- Cifrar con una clave fija no basta. Hay tres problemas distintos, cada uno con su pieza del protocolo: la tabla los recorre de izquierda a derecha.
- Pasa la palabra a Daniel para el primero: cómo acordar la clave.

## 3. X3DH paso a paso (Daniel, 1:30)

- Recorre los números del esquema en orden. **1**: Bob deja en Eve su paquete: su identidad, una preclave firmada y varias preclaves de un solo uso. **2**: Alice lo pide; Bob puede estar desconectado. **3**: Eve se lo entrega con una sola preclave de un solo uso y la saca de su almacén.
- Alice calcula los cuatro Diffie-Hellman con su identidad y una clave efímera nueva, y de los cuatro sale $SK$ con HKDF.
- **4**: Alice manda el mensaje inicial a través de Eve, con sus claves públicas y el primer texto cifrado. Bob, cuando se conecta, hace las mismas cuentas con los papeles cambiados y llega a la misma $SK$.
- Señala el recuadro del centro: Eve ve todas las públicas y lo graba todo, pero sin una privada no llega a $SK$.

## 4. Qué impide cada pieza de X3DH (Daniel, 1:00)

- $DH_1$ y $DH_2$ mezclan las dos identidades: es la autenticación. $DH_3$ y $DH_4$ usan claves que se borran: si mañana roban las identidades, la clave de hoy sigue a salvo.
- La firma impide que Eve cambie solo la preclave. Pero Eve puede cambiar el paquete entero, con una identidad suya, y todo verifica. Eso solo lo detectan los números de seguridad, que Alice y Bob comparan en persona; se verá en la segunda escena de la demostración.
- El recuadro de abajo es nuestra única simplificación de X3DH: dos claves de identidad en vez de una.
- Pasa la palabra a Juan: ya hay clave; ahora, qué pasa con cada mensaje.

## 5. Trinquete simétrico (Juan, 1:00)

- Cada mensaje usa una clave nueva, $MK_i$, que sale de la clave de cadena con un HMAC; la cadena avanza con otro HMAC.
- El HMAC no se invierte: quien roba $CK_2$ no saca $CK_1$ ni las claves de los mensajes anteriores, que ya se borraron. Es el secreto hacia adelante.
- La excepción: la clave de un mensaje perdido se guarda hasta que llegue. Es A5 en la demostración.
- El problema que queda, en el recuadro rojo: desde $CK_2$, Eve sigue la cadena hacia adelante.

## 6. Trinquete de Diffie-Hellman (Juan, 1:00)

- En cada cambio de turno, quien escribe genera un par nuevo y mezcla un Diffie-Hellman nuevo en la cadena raíz. Su pública viaja en el encabezado; la privada nunca sale de su computador.
- Lee la figura de izquierda a derecha, con el guion: tras el robo, Eve tiene la cadena con que Bob envía B3 y B4. Alice gira con la pública vigente de Bob, cuya privada Eve robó, y por eso A7 todavía se lee.
- Cuando Bob contesta, genera un par que Eve nunca vio, y Eve pierde el hilo. Es la seguridad poscompromiso, y tarda un ida y vuelta.

## 7. Qué lee Eve después del robo (Juan, 1:00)

- La tabla resume la demostración: cinco grupos de mensajes y tres diseños.
- Con una clave fija, Eve lo lee todo. Con solo el trinquete simétrico protege el pasado pero no el futuro. Con el doble trinquete, lo de antes del robo queda ilegible salvo A5, y lo de después del primer par nuevo de Bob también.
- Esta tabla la dio el atacante en el ensayo con los tres computadores, y el panel la va a dibujar en vivo.
- Pasa la palabra a Santiago para el montaje.

## 8. Tres computadores (Santiago, 0:45)

- Alice y Bob son dos portátiles con un cliente de consola cada uno; Eve es el tercero, el que se proyecta, y corre el servidor, el atacante, el panel y Wireshark.
- Están en el hotspot de un celular, sin internet.
- Por qué Eve es el servidor: es quien ve pasar todo, y es el modelo de amenaza. El robo es copiar el archivo de estado de Bob en una memoria USB.

## 9. Implementación (Santiago, 1:15)

- Las capas: el núcleo criptográfico no sabe nada de red ni de disco; de la biblioteca solo se toman las primitivas.
- Eve escribe todo lo que ve en un registro y el atacante lo que consigue leer en otro. El panel solo dibuja esos dos registros: nunca recibe nada de los computadores de Alice o de Bob.
- La persistencia es parte de la seguridad: se guarda antes de enviar, porque si el estado retrocediera AES-GCM repetiría clave y nonce.
- Los mensajes pueden llegar desordenados o perderse sin romper la sesión.
- $638$ pruebas, con los vectores oficiales de los RFC y de libsignal.

## 10. La demostración (Santiago, 0:45)

- Este es el guion que van a leer Alice y Bob: Eve pierde A5 a propósito, y después de A6 roba el estado de Bob.
- Qué mirar en el panel: el pasado ilegible salvo A5, B3, B4 y A7 leídos en directo, y el aviso de que Eve perdió el hilo con B5.
- Después, la escena del intermediario: Eve suplanta a Bob, lee el mensaje de Alice, y los números de seguridad la delatan.
- Se pasa a la pantalla del panel.

## 11. Límites (los tres, 0:30)

- Cada uno dice una línea: Santiago los metadatos, Daniel las preclaves de un solo uso, Juan el adversario activo después del robo.
- Cierra quien presente: los números de seguridad solo protegen si de verdad se comparan.
