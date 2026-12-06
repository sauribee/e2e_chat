# Project_Signal

Chat cifrado de extremo a extremo tipo Signal, en Python, con X3DH y el doble trinquete: Alice y Bob conversan a través de Eve, que es a la vez el servidor de retransmisión y el adversario. Es el proyecto final del curso de Criptografía y seguridad.

## Instalación

En Windows, con Python 3.12, desde la raíz del repositorio:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

El script crea el entorno `.venv`, instala las dependencias de `requirements.txt` y corre las pruebas.

## Planes

Los planes de implementación están en [`Planes/`](Planes/): el maestro fija el diseño y el contrato entre módulos, y cada integrante tiene el suyo.
