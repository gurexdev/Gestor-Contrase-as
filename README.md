# 🔐 Gestor de Contraseñas CLI

[![Pruebas](https://github.com/gurexdev/Gestor-Contrase-as/actions/workflows/pruebas.yml/badge.svg)](https://github.com/gurexdev/Gestor-Contrase-as/actions/workflows/pruebas.yml)

Un gestor de contraseñas de línea de comandos en **Python**. Guarda tus
credenciales en un único archivo **cifrado en tu equipo**, sin cuentas ni nube.

[English summary](#english)

> ⚠️ **Aviso**: este proyecto es **educativo** y no ha pasado una auditoría
> profesional. Para uso real prefiere **Bitwarden**, **KeePassXC** o **1Password**.

## ✨ Características

- 🔒 Cifra **todo**: contraseñas, usuarios y nombres de los servicios.
- 🐌 Clave derivada con **scrypt**, con los parámetros que recomienda
  [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- 🎲 Generador de contraseñas seguro.
- 🩺 Revisión de contraseñas débiles, repetidas y, si quieres, filtradas.
- 🔑 Cambio de contraseña maestra.
- 📦 Copias cifradas: exportar e importar.
- ⏱️ Bloqueo automático del menú por inactividad.
- 💾 Guardado seguro: un corte de luz no deja la bóveda a medias.
- 📚 Un solo archivo comentado, pensado para **aprender** criptografía aplicada.

## 🚀 Instalación

Necesitas Python **3.9** o superior.

```bash
git clone https://github.com/gurexdev/Gestor-Contrase-as.git
cd Gestor-Contrase-as
pip install -r requirements.txt
```

## ▶️ Uso

Con menú:

```bash
python gestor_contrasenas.py
```

La primera vez crearás la contraseña maestra. **Si la olvidas, no hay forma de
recuperar la bóveda.**

Con comandos directos:

| Comando | Qué hace |
|---|---|
| `agregar github` | Añade o actualiza una entrada |
| `listar` | Lista los servicios |
| `buscar ana` | Busca por servicio o usuario |
| `ver github` | Muestra una contraseña (basta parte del nombre) |
| `eliminar github` | Elimina una entrada |
| `generar --longitud 24` | Genera una contraseña sin guardarla |
| `revisar --filtradas` | Busca contraseñas débiles, repetidas o filtradas |
| `cambiar-maestra` | Cambia la contraseña maestra |
| `exportar copia.json` | Guarda una copia cifrada con otra contraseña |
| `importar copia.json` | Incorpora las entradas de otra bóveda |

```bash
python gestor_contrasenas.py ver github
python gestor_contrasenas.py --boveda ~/privado/boveda.json listar
python gestor_contrasenas.py --bloqueo 2      # bloquea el menú a los 2 minutos
```

## ⬆️ Si ya usabas la primera versión

Tu bóveda sigue funcionando. Al abrirla, el programa te ofrece pasarla al
formato nuevo con la misma contraseña maestra, y antes guarda una copia del
archivo original como `boveda.v1.json`.

- Si dices que no, se abre en **solo lectura** y el archivo no se toca.
- La versión antigua del programa no puede abrir el formato nuevo.
- Borra la copia cuando compruebes que todo está bien: en ella los usuarios y los
  servicios siguen a la vista.

## 🛡️ Cómo te protege

| Componente | Para qué sirve |
|---|---|
| Contraseña maestra | No se guarda; solo sirve para derivar la clave en memoria. |
| scrypt (N=2¹⁷, r=8, p=1) | Cada intento cuesta tiempo y 128 MiB de memoria, lo que frena la fuerza bruta. |
| Salt aleatorio | Impide usar claves calculadas de antemano. |
| Fernet (AES-128-CBC + HMAC-SHA256) | Cifra y detecta si el archivo fue modificado. |
| `secrets` | Azar criptográfico para generar contraseñas. |

El archivo `boveda.json` solo muestra lo necesario para derivar la clave:

```json
{
  "version": 2,
  "kdf": {"nombre": "scrypt", "n": 131072, "r": 8, "p": 1, "salt": "Zm9v..."},
  "datos": "gAAAAABl..."
}
```

### Contraseñas filtradas

`revisar --filtradas` es la única función que usa internet. Consulta
[Have I Been Pwned](https://haveibeenpwned.com/Passwords) enviando solo los 5
primeros caracteres del hash SHA-1 de cada contraseña. La comparación final se
hace en tu equipo, así que el servicio no recibe la contraseña ni su hash completo.

## 🎯 Modelo de amenaza

**Protege contra** alguien que copia tu `boveda.json` sin conocer la maestra, o
que modifica su contenido.

**No protege contra:**

- Malware o keyloggers en tu equipo.
- Alguien que lee la memoria. Tras el bloqueo el programa descarta los datos,
  pero Python no garantiza que se borren de la memoria al instante.
- Alguien que reemplaza el archivo por una copia tuya más antigua.
- Miradas a la pantalla: `ver` muestra la contraseña en la terminal.

## ✅ Buenas prácticas

- Usa como maestra una frase larga de varias palabras sin relación.
- Haz copias con `exportar` y guárdalas en otro dispositivo.
- No subas nunca una bóveda a un repositorio público.

## 🧪 Pruebas

```bash
pip install pytest
python -m pytest
```

## English

A small, educational command-line password manager in Python. It keeps your
credentials in one local file and encrypts all of it (Fernet, with a key derived
by scrypt). It includes a password generator, weak/reused/breached password
checks, encrypted export and import, and an idle lock. The interface is in
Spanish. It has not been professionally audited, so use an established password
manager for real accounts.

## 📄 Licencia

© 2026 CodeGurex. **Todos los derechos reservados.** Puedes descargarlo y usarlo gratis, sin
modificarlo. No puedes modificarlo, copiarlo ni redistribuirlo sin permiso por escrito. Lee la
[licencia completa](LICENSE).
