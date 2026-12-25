"""
Gestor de Contraseñas CLI (Educativo)
=====================================

Guarda contraseñas en un archivo local cifrado con criptografía
estándar (Fernet = AES-128-CBC + HMAC-SHA256).

¿Cómo se protege la información?
--------------------------------
1. El usuario introduce una CONTRASEÑA MAESTRA, que nunca se guarda.
2. De ella se deriva una CLAVE con scrypt y un "salt" aleatorio. scrypt
   es lento y consume mucha memoria a propósito, para encarecer los
   ataques de fuerza bruta.
3. Con esa clave se cifra TODO el contenido: contraseñas, usuarios y
   también los nombres de los servicios.

Las bóvedas creadas con la primera versión (PBKDF2, con usuarios y
servicios a la vista) se detectan y se actualizan al abrirlas.

Dependencias:
    pip install cryptography

Uso:
    python gestor_contrasenas.py              # menú interactivo
    python gestor_contrasenas.py --help       # comandos directos
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import math
import os
import secrets
import string
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    print("[!] Falta la librería 'cryptography'. Instálala con:")
    print("    pip install cryptography")
    sys.exit(1)


# Archivo donde se guarda la "bóveda" cifrada, salvo que se use --boveda.
RUTA_BOVEDA = Path(__file__).parent / "boveda.json"

VERSION_FORMATO = 2

# Parámetros mínimos de scrypt que recomienda OWASP (128 MiB de memoria).
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1

# Iteraciones de PBKDF2 de la primera versión. Solo para leer bóvedas antiguas.
ITERACIONES_V1 = 480_000

MIN_MAESTRA = 12
MIN_LONGITUD = 8
MAX_LONGITUD = 128
SIMBOLOS = "!@#$%^&*()-_=+[]{},.?"

MINUTOS_BLOQUEO = 5
URL_FILTRADAS = "https://api.pwnedpasswords.com/range/"


class ErrorBoveda(Exception):
    """Problema que se explica al usuario sin mostrar una traza."""


class ContrasenaIncorrecta(ErrorBoveda):
    """La contraseña maestra no abre la bóveda."""


class SesionBloqueada(Exception):
    """El usuario estuvo inactivo demasiado tiempo."""


# ---------------------------------------------------------------------------
# Criptografía
# ---------------------------------------------------------------------------

def derivar_clave(maestra: str, salt: bytes, n: int = SCRYPT_N,
                  r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    """
    Deriva una clave Fernet a partir de la contraseña maestra.

    Se normaliza el texto porque una "ñ" o una tilde se puede codificar
    de dos formas según el sistema, y ambas deben abrir la misma bóveda.
    """
    normalizada = unicodedata.normalize("NFC", maestra).encode("utf-8")
    kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
    return base64.urlsafe_b64encode(kdf.derive(normalizada))


def derivar_clave_v1(maestra: str, salt: bytes) -> bytes:
    """Derivación de la primera versión (PBKDF2, sin normalizar)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=ITERACIONES_V1)
    return base64.urlsafe_b64encode(kdf.derive(maestra.encode("utf-8")))


# ---------------------------------------------------------------------------
# Archivos
# ---------------------------------------------------------------------------

def escribir_atomico(ruta: Path, contenido: bytes) -> None:
    """
    Escribe en un archivo temporal y luego lo renombra. Si el equipo se
    apaga a mitad, queda la bóveda anterior completa y no una a medias.
    El temporal nace con permisos solo para el usuario (en Linux y macOS).
    """
    ruta = ruta.resolve()
    descriptor, temporal = tempfile.mkstemp(dir=ruta.parent, prefix=".boveda-")
    try:
        with os.fdopen(descriptor, "wb") as f:
            f.write(contenido)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporal, ruta)
    except BaseException:
        Path(temporal).unlink(missing_ok=True)
        raise


def ruta_libre(ruta: Path) -> Path:
    """Devuelve la ruta, o una variante numerada si ya existe."""
    candidata, numero = ruta, 1
    while candidata.exists():
        candidata = ruta.with_name(f"{ruta.stem}-{numero}{ruta.suffix}")
        numero += 1
    return candidata


def leer_documento(ruta: Path) -> tuple[dict, bytes]:
    """Lee el JSON de una bóveda y devuelve también los bytes originales."""
    contenido = ruta.read_bytes()
    try:
        documento = json.loads(contenido)
    except ValueError:
        documento = None
    if not isinstance(documento, dict):
        raise ErrorBoveda(f"'{ruta}' no es una bóveda válida o está dañada.")
    return documento, contenido


def es_v1(documento: dict) -> bool:
    return "version" not in documento and {
        "salt", "verificador", "entradas"} <= documento.keys()


# ---------------------------------------------------------------------------
# Bóveda
# ---------------------------------------------------------------------------

class Boveda:
    """Una bóveda abierta: las entradas descifradas y la clave para guardarlas."""

    def __init__(self, ruta: Path, salt: bytes, fernet: Fernet, entradas: dict):
        self.ruta = ruta
        self.salt = salt
        self.fernet = fernet
        self.entradas = entradas
        self.solo_lectura = False
        self.ilegibles: list[str] = []
        self._en_disco: bytes | None = None  # para detectar cambios ajenos

    @classmethod
    def crear(cls, ruta: Path, maestra: str, entradas: dict | None = None) -> Boveda:
        salt = secrets.token_bytes(16)
        return cls(ruta, salt, Fernet(derivar_clave(maestra, salt)), entradas or {})

    @classmethod
    def abrir(cls, ruta: Path, maestra: str) -> Boveda:
        """
        Abre una bóveda. Las de la primera versión quedan en solo lectura:
        para guardarlas hay que pasar antes por `migrar`.
        """
        documento, contenido = leer_documento(ruta)
        try:
            if es_v1(documento):
                boveda = cls._abrir_v1(ruta, documento, maestra)
            elif documento.get("version") == VERSION_FORMATO:
                boveda = cls._abrir_v2(ruta, documento, maestra)
            else:
                raise ErrorBoveda(
                    f"El formato de '{ruta}' no se reconoce. Puede ser de una "
                    "versión más nueva del programa.")
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise ErrorBoveda(f"La bóveda '{ruta}' está dañada.") from error
        boveda._en_disco = contenido
        return boveda

    @classmethod
    def _abrir_v2(cls, ruta: Path, documento: dict, maestra: str) -> Boveda:
        kdf = documento["kdf"]
        n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
        # Un archivo manipulado no debe poder agotar la memoria del equipo.
        if kdf["nombre"] != "scrypt" or n > 2**20 or r > 16 or p > 4:
            raise ValueError("parámetros de derivación no admitidos")
        salt = base64.b64decode(kdf["salt"], validate=True)
        fernet = Fernet(derivar_clave(maestra, salt, n, r, p))
        try:
            claro = fernet.decrypt(documento["datos"].encode("ascii"))
        except InvalidToken:
            raise ContrasenaIncorrecta(
                "Contraseña incorrecta, o el archivo fue modificado.") from None
        boveda = cls(ruta, salt, fernet, json.loads(claro)["entradas"])
        boveda._parametros = (n, r, p)
        return boveda

    @classmethod
    def _abrir_v1(cls, ruta: Path, documento: dict, maestra: str) -> Boveda:
        salt = base64.b64decode(documento["salt"], validate=True)
        fernet = Fernet(derivar_clave_v1(maestra, salt))
        try:
            fernet.decrypt(documento["verificador"].encode("ascii"))
        except InvalidToken:
            raise ContrasenaIncorrecta("Contraseña incorrecta.") from None

        entradas, ilegibles = {}, []
        for servicio, datos in documento["entradas"].items():
            try:
                clara = fernet.decrypt(datos["contrasena"].encode("ascii"))
                entradas[servicio] = {
                    "usuario": datos["usuario"],
                    "contrasena": clara.decode("utf-8"),
                    "modificada": None,
                }
            except (InvalidToken, KeyError, TypeError, ValueError, AttributeError):
                ilegibles.append(servicio)
        boveda = cls(ruta, salt, fernet, entradas)
        boveda.solo_lectura = True
        boveda.ilegibles = ilegibles
        return boveda

    _parametros = (SCRYPT_N, SCRYPT_R, SCRYPT_P)

    def serializar(self) -> bytes:
        n, r, p = self._parametros
        claro = json.dumps({"entradas": self.entradas}, ensure_ascii=False)
        documento = {
            "version": VERSION_FORMATO,
            "kdf": {"nombre": "scrypt", "n": n, "r": r, "p": p,
                    "salt": base64.b64encode(self.salt).decode("ascii")},
            "datos": self.fernet.encrypt(claro.encode("utf-8")).decode("ascii"),
        }
        return json.dumps(documento, indent=2).encode("ascii")

    def exigir_escritura(self) -> None:
        if self.solo_lectura:
            raise ErrorBoveda("La bóveda está en solo lectura: actualiza su "
                              "formato para poder hacer cambios.")

    def guardar(self) -> None:
        self.exigir_escritura()
        actual = self.ruta.read_bytes() if self.ruta.exists() else None
        if actual != self._en_disco:
            raise ErrorBoveda("Otro programa cambió la bóveda mientras estaba "
                              "abierta. No se guardó nada: vuelve a abrirla.")
        contenido = self.serializar()
        escribir_atomico(self.ruta, contenido)
        self._en_disco = contenido

    def poner(self, servicio: str, usuario: str, contrasena: str) -> None:
        self._cambiar({**self.entradas, servicio: {
            "usuario": usuario,
            "contrasena": contrasena,
            "modificada": time.strftime("%Y-%m-%d"),
        }})

    def quitar(self, servicio: str) -> None:
        self._cambiar({k: v for k, v in self.entradas.items() if k != servicio})

    def fusionar(self, otras: dict, sobrescribir: bool) -> tuple[int, list[str]]:
        """Añade entradas de otra bóveda. Devuelve (añadidas, omitidas)."""
        omitidas = [] if sobrescribir else sorted(otras.keys() & self.entradas.keys())
        nuevas = {k: v for k, v in otras.items() if k not in omitidas}
        self._cambiar({**self.entradas, **nuevas})
        return len(nuevas), omitidas

    def _cambiar(self, entradas: dict) -> None:
        """Aplica un cambio, y lo deshace en memoria si no se pudo guardar."""
        anteriores, self.entradas = self.entradas, entradas
        try:
            self.guardar()
        except BaseException:
            self.entradas = anteriores
            raise

    def cambiar_maestra(self, nueva: str) -> None:
        """Cifra todo de nuevo con otra contraseña y otro salt."""
        reemplazo = Boveda.crear(self.ruta, nueva, self.entradas)
        reemplazo.solo_lectura = self.solo_lectura
        reemplazo._en_disco = self._en_disco
        reemplazo.guardar()
        self.__dict__.update(reemplazo.__dict__)
        self._parametros = reemplazo._parametros

    def migrar(self, maestra: str) -> Path:
        """
        Pasa una bóveda de la primera versión al formato actual y devuelve
        la ruta de la copia del archivo original.
        """
        nueva = Boveda.crear(self.ruta, maestra, self.entradas)
        nueva._en_disco = self._en_disco
        copia = ruta_libre(self.ruta.with_name(self.ruta.stem + ".v1.json"))
        escribir_atomico(copia, self._en_disco)
        nueva.guardar()
        self.__dict__.update(nueva.__dict__)
        return copia

    def buscar(self, texto: str) -> list[str]:
        """Servicios cuyo nombre o usuario contiene el texto."""
        texto = texto.casefold()
        return sorted((s for s, d in self.entradas.items()
                       if texto in s.casefold() or texto in d["usuario"].casefold()),
                      key=str.casefold)

    def resolver(self, nombre: str) -> str:
        """Encuentra un servicio sin exigir mayúsculas ni el nombre completo."""
        if nombre in self.entradas:
            return nombre
        iguales = [s for s in self.entradas if s.casefold() == nombre.casefold()]
        if len(iguales) == 1:
            return iguales[0]
        parecidos = self.buscar(nombre) if nombre else []
        if len(parecidos) == 1:
            return parecidos[0]
        if parecidos:
            raise ErrorBoveda(f"'{nombre}' coincide con varios servicios: "
                              + ", ".join(parecidos))
        raise ErrorBoveda(f"No existe ninguna entrada para '{nombre}'.")


# ---------------------------------------------------------------------------
# Contraseñas: generar y evaluar
# ---------------------------------------------------------------------------

def generar_contrasena(longitud: int = 20, simbolos: bool = True) -> str:
    """
    Genera una contraseña con `secrets` (criptográficamente seguro, a
    diferencia de `random`) que incluye todos los tipos de carácter.
    """
    if not MIN_LONGITUD <= longitud <= MAX_LONGITUD:
        raise ErrorBoveda(
            f"La longitud debe estar entre {MIN_LONGITUD} y {MAX_LONGITUD}.")
    grupos = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if simbolos:
        grupos.append(SIMBOLOS)
    alfabeto = "".join(grupos)
    # Se repite hasta cumplir, en vez de forzar posiciones, para no
    # introducir patrones en el resultado.
    while True:
        contrasena = "".join(secrets.choice(alfabeto) for _ in range(longitud))
        if all(any(c in grupo for c in contrasena) for grupo in grupos):
            return contrasena


COMUNES = ("password", "contrasena", "qwerty", "asdf", "admin", "welcome",
           "bienvenido", "letmein", "iloveyou", "teamo", "dragon", "monkey",
           "secret", "secreto", "abc123", "master", "maestra", "hola")


def fortaleza(contrasena: str) -> str:
    """
    Estimación orientativa: "débil", "aceptable" o "fuerte". Cuenta los bits
    que tendría si fuera aleatoria y descuenta palabras comunes,
    repeticiones y secuencias como "1234".
    """
    alfabeto = sum(len(g) for g in (string.ascii_lowercase, string.ascii_uppercase,
                                    string.digits) if any(c in g for c in contrasena))
    if any(not c.isascii() or not c.isalnum() for c in contrasena):
        alfabeto += len(string.punctuation)

    simple = unicodedata.normalize("NFD", contrasena.casefold())
    simple = "".join(c for c in simple if not unicodedata.combining(c))
    simple = simple.translate(str.maketrans("013457@$", "oieastas"))
    original = contrasena.casefold()
    descuento = sum(len(p) - 1 for p in COMUNES if p in simple or p in original)
    descuento += sum(1 for a, b in zip(original, original[1:])
                     if ord(b) - ord(a) in (-1, 0, 1))
    efectivos = min(max(len(contrasena) - descuento, 0),
                    2 * len(set(contrasena)))
    bits = efectivos * math.log2(alfabeto) if alfabeto else 0
    return "débil" if bits < 50 else "aceptable" if bits < 75 else "fuerte"


def veces_filtrada(contrasena: str) -> int:
    """
    Consulta en Have I Been Pwned cuántas veces apareció en filtraciones.

    La contraseña no sale del equipo: solo se envían los 5 primeros
    caracteres de su hash SHA-1 y la comparación se hace aquí.
    """
    resumen = hashlib.sha1(contrasena.encode("utf-8"),
                           usedforsecurity=False).hexdigest().upper()
    peticion = urllib.request.Request(
        URL_FILTRADAS + resumen[:5],
        headers={"User-Agent": "gestor-contrasenas-cli", "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(peticion, timeout=10) as respuesta:
            lineas = respuesta.read().decode("ascii").splitlines()
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ErrorBoveda(f"No se pudo consultar Have I Been Pwned: {error}") from error
    for linea in lineas:
        sufijo, _, veces = linea.partition(":")
        if sufijo == resumen[5:]:
            return int(veces)
    return 0


def revisar(entradas: dict, filtradas: bool = False) -> dict[str, list[str]]:
    """Devuelve los problemas de cada servicio."""
    usos: dict[str, list[str]] = {}
    for servicio, datos in entradas.items():
        usos.setdefault(datos["contrasena"], []).append(servicio)

    problemas: dict[str, list[str]] = {}
    for contrasena, servicios in usos.items():
        comunes = []
        if fortaleza(contrasena) == "débil":
            comunes.append("débil")
        if filtradas and (veces := veces_filtrada(contrasena)):
            comunes.append(f"filtrada {veces} veces")
        for servicio in servicios:
            otros = [s for s in servicios if s != servicio]
            repetida = ["repetida en " + ", ".join(sorted(otros))] if otros else []
            if comunes or repetida:
                problemas[servicio] = comunes + repetida
    return problemas


# ---------------------------------------------------------------------------
# Entrada de datos y bloqueo por inactividad
# ---------------------------------------------------------------------------

class Bloqueo:
    """
    Vigila cada pregunta del menú. Si nadie responde a tiempo, llama a
    `al_bloquear` (que olvida la bóveda) sin esperar a que el usuario vuelva.
    """

    def __init__(self) -> None:
        self.segundos = 0.0
        self.al_bloquear = lambda: None

    def preguntar(self, funcion, texto: str) -> str:
        if not self.segundos:
            return funcion(texto)
        vencido = threading.Event()

        def vencer() -> None:
            vencido.set()
            self.al_bloquear()

        reloj = threading.Timer(self.segundos, vencer)
        reloj.daemon = True
        reloj.start()
        try:
            respuesta = funcion(texto)
        finally:
            reloj.cancel()
        if vencido.is_set():
            reloj.join()
            raise SesionBloqueada
        return respuesta


bloqueo = Bloqueo()


def preguntar(texto: str) -> str:
    return bloqueo.preguntar(input, texto).strip()


def preguntar_secreto(texto: str) -> str:
    return bloqueo.preguntar(getpass.getpass, texto)


def confirmar(texto: str, por_defecto: bool = False) -> bool:
    respuesta = preguntar(f"{texto} ({'S/n' if por_defecto else 's/N'}): ").lower()
    return respuesta in ("s", "si", "sí") if respuesta else por_defecto


def pedir_longitud() -> int:
    while True:
        try:
            longitud = int(preguntar("Longitud [20]: ") or 20)
        except ValueError:
            longitud = 0
        if MIN_LONGITUD <= longitud <= MAX_LONGITUD:
            return longitud
        print(f"[!] Escribe un número entre {MIN_LONGITUD} y {MAX_LONGITUD}.")


def pedir_contrasena_nueva(descripcion: str) -> str:
    """Pide dos veces una contraseña que protegerá una bóveda."""
    while True:
        nueva = preguntar_secreto(f"Crea {descripcion}: ")
        if len(nueva) < MIN_MAESTRA:
            print(f"[!] Usa al menos {MIN_MAESTRA} caracteres. Una frase de varias "
                  "palabras es fácil de recordar.")
            continue
        if fortaleza(nueva) == "débil":
            print("[!] Es fácil de adivinar. Prueba con varias palabras sin relación.")
            continue
        if nueva != preguntar_secreto("Repítela: "):
            print("[!] No coinciden, vuelve a intentarlo.\n")
            continue
        return nueva


# ---------------------------------------------------------------------------
# Abrir o crear
# ---------------------------------------------------------------------------

def pedir_y_abrir(ruta: Path, texto: str) -> tuple[Boveda, str]:
    for restantes in (2, 1, 0):
        maestra = preguntar_secreto(texto)
        try:
            return Boveda.abrir(ruta, maestra), maestra
        except ContrasenaIncorrecta as error:
            print(f"[!] {error} ({restantes} intentos restantes)")
    raise ErrorBoveda("Demasiados intentos fallidos.")


def ofrecer_migracion(boveda: Boveda, maestra: str) -> None:
    print("\n[i] Esta bóveda usa el formato antiguo, que deja a la vista los "
          "usuarios\n    y los nombres de los servicios. El nuevo lo cifra todo.")
    if boveda.ilegibles:
        print("[!] Estas entradas están dañadas y no pasarán al formato nuevo "
              "(seguirán\n    en la copia): " + ", ".join(boveda.ilegibles))
    if not confirmar("¿Actualizarla ahora? Se guardará una copia de la original",
                     por_defecto=not boveda.ilegibles):
        print("[i] Se abre en solo lectura.\n")
        return
    copia = boveda.migrar(maestra)
    print(f"[✓] Bóveda actualizada. Copia de la original: {copia}")
    print("    Bórrala cuando compruebes que todo está bien.")
    if len(maestra) < MIN_MAESTRA or fortaleza(maestra) == "débil":
        print("[i] Tu contraseña maestra es corta o fácil de adivinar. "
              "Conviene cambiarla.")
    print()


def abrir_o_crear(ruta: Path) -> Boveda:
    if not ruta.exists():
        print(f"[i] No hay una bóveda en {ruta}. Vamos a crearla.")
        print("    Si olvidas la contraseña maestra no hay forma de recuperarla.\n")
        boveda = Boveda.crear(ruta, pedir_contrasena_nueva("tu contraseña MAESTRA"))
        boveda.guardar()
        print("[✓] Bóveda creada.\n")
        return boveda
    boveda, maestra = pedir_y_abrir(ruta, "Contraseña maestra: ")
    if boveda.solo_lectura:
        ofrecer_migracion(boveda, maestra)
    return boveda


# ---------------------------------------------------------------------------
# Acciones (compartidas por el menú y los comandos)
# ---------------------------------------------------------------------------

def accion_agregar(boveda: Boveda, servicio: str | None = None) -> None:
    boveda.exigir_escritura()
    servicio = servicio or preguntar("Servicio (ej. github): ")
    if not servicio:
        raise ErrorBoveda("El nombre del servicio no puede estar vacío.")
    # Evita tener "GitHub" y "github" como entradas distintas sin querer.
    if servicio not in boveda.entradas:
        servicio = next((s for s in boveda.entradas
                         if s.casefold() == servicio.casefold()), servicio)
    anterior = boveda.entradas.get(servicio)
    if anterior and not confirmar(f"'{servicio}' ya existe. ¿Actualizarla?"):
        return

    if anterior:
        usuario = (preguntar(f"Usuario o email [{anterior['usuario']}]: ")
                   or anterior["usuario"])
    else:
        usuario = preguntar("Usuario o email: ")
    if confirmar("¿Generar contraseña automáticamente?", por_defecto=True):
        contrasena = generar_contrasena(pedir_longitud())
        print(f"[+] Contraseña generada: {contrasena}")
    else:
        contrasena = preguntar_secreto("Contraseña: ")
        if not contrasena:
            raise ErrorBoveda("La contraseña no puede estar vacía.")
        print(f"[i] Fortaleza estimada: {fortaleza(contrasena)}")
    boveda.poner(servicio, usuario, contrasena)
    print(f"[✓] Entrada '{servicio}' guardada y cifrada.")


def accion_listar(boveda: Boveda, texto: str = "") -> None:
    servicios = boveda.buscar(texto)
    if not servicios:
        print("[i] Sin resultados." if texto else "[i] La bóveda está vacía.")
    for servicio in servicios:
        print(f"  - {servicio}  ({boveda.entradas[servicio]['usuario']})")


def accion_ver(boveda: Boveda, servicio: str | None = None) -> None:
    servicio = boveda.resolver(servicio or preguntar("Servicio a consultar: "))
    datos = boveda.entradas[servicio]
    print(f"\n  Servicio   : {servicio}")
    print(f"  Usuario    : {datos['usuario']}")
    print(f"  Contraseña : {datos['contrasena']}")
    print(f"  Modificada : {datos.get('modificada') or 'sin fecha'}\n")


def accion_eliminar(boveda: Boveda, servicio: str | None = None) -> None:
    boveda.exigir_escritura()
    servicio = boveda.resolver(servicio or preguntar("Servicio a eliminar: "))
    if confirmar(f"¿Eliminar '{servicio}'?"):
        boveda.quitar(servicio)
        print(f"[✓] '{servicio}' eliminada.")


def accion_revisar(boveda: Boveda, filtradas: bool | None = None) -> None:
    if filtradas is None:
        filtradas = confirmar("¿Buscar también en filtraciones conocidas? Usa "
                              "internet, sin enviar tus contraseñas")
    problemas = revisar(boveda.entradas, filtradas)
    for servicio in sorted(problemas, key=str.casefold):
        print(f"  - {servicio}: {'; '.join(problemas[servicio])}")
    print(f"[i] {len(problemas)} de {len(boveda.entradas)} entradas por mejorar.")


def accion_cambiar_maestra(boveda: Boveda) -> None:
    boveda.exigir_escritura()
    Boveda.abrir(boveda.ruta, preguntar_secreto("Contraseña maestra ACTUAL: "))
    boveda.cambiar_maestra(pedir_contrasena_nueva("la NUEVA contraseña maestra"))
    print("[✓] Contraseña maestra cambiada.")
    print("[i] Las copias que hayas hecho antes se siguen abriendo con la anterior.")


def accion_exportar(boveda: Boveda, destino: str | None = None) -> None:
    ruta = Path(destino or preguntar("Archivo de destino: ") or ".").expanduser()
    if ruta.exists():
        raise ErrorBoveda(f"'{ruta}' ya existe. Elige otro nombre.")
    copia = Boveda.crear(ruta, pedir_contrasena_nueva("la contraseña de la copia"),
                         boveda.entradas)
    copia.guardar()
    print(f"[✓] {len(boveda.entradas)} entradas exportadas, cifradas, a {ruta}")


def accion_importar(boveda: Boveda, origen: str | None = None,
                    sobrescribir: bool | None = None) -> None:
    boveda.exigir_escritura()
    ruta = Path(origen or preguntar("Bóveda a importar: ") or ".").expanduser()
    if not ruta.is_file():
        raise ErrorBoveda(f"No existe el archivo '{ruta}'.")
    otra, _ = pedir_y_abrir(ruta, "Contraseña de esa bóveda: ")
    if sobrescribir is None:
        sobrescribir = confirmar("Si un servicio ya existe, ¿reemplazarlo?")
    añadidas, omitidas = boveda.fusionar(otra.entradas, sobrescribir)
    print(f"[✓] {añadidas} entradas importadas.")
    if omitidas:
        print("[i] Ya existían y no se tocaron: " + ", ".join(omitidas))
    if otra.ilegibles:
        print("[!] Dañadas, no se importaron: " + ", ".join(otra.ilegibles))


def accion_generar() -> None:
    longitud = pedir_longitud()
    simbolos = confirmar("¿Incluir símbolos?", por_defecto=True)
    print(f"\n  -> {generar_contrasena(longitud, simbolos)}\n")


# ---------------------------------------------------------------------------
# Menú interactivo
# ---------------------------------------------------------------------------

MENU = """
╔══════════════════════════════════════════╗
║   GESTOR DE CONTRASEÑAS CLI (EDUCATIVO)  ║
╚══════════════════════════════════════════╝
  1. Añadir / actualizar entrada
  2. Listar servicios guardados
  3. Consultar contraseña
  4. Eliminar entrada
  5. Generar contraseña (sin guardar)
  6. Buscar
  7. Revisar contraseñas débiles o repetidas
  8. Cambiar la contraseña maestra
  9. Exportar copia cifrada
 10. Importar otra bóveda
  0. Salir
"""

ACCIONES = {
    "1": accion_agregar,
    "2": accion_listar,
    "3": accion_ver,
    "4": accion_eliminar,
    "5": lambda boveda: accion_generar(),
    "6": lambda boveda: accion_listar(boveda, preguntar("Texto a buscar: ")),
    "7": accion_revisar,
    "8": accion_cambiar_maestra,
    "9": accion_exportar,
    "10": accion_importar,
}


def ejecutar_menu(ruta: Path, minutos: float) -> None:
    boveda: Boveda | None = abrir_o_crear(ruta)

    def bloquear() -> None:
        nonlocal boveda
        boveda = None
        if sys.stdout.isatty():
            print("\033[2J\033[3J\033[H", end="")  # borra lo que hubiera en pantalla
        print("\n[i] Bóveda bloqueada por inactividad. Pulsa Enter para continuar.",
              flush=True)

    bloqueo.al_bloquear = bloquear
    while True:
        try:
            if boveda is None:
                bloqueo.segundos = 0
                boveda = abrir_o_crear(ruta)
            bloqueo.segundos = minutos * 60
            print(MENU)
            opcion = preguntar("Opción: ")
            if opcion == "0":
                print("¡Hasta luego!")
                return
            accion = ACCIONES.get(opcion)
            if accion is None:
                print("[!] Opción no válida.")
                continue
            accion(boveda)
        except SesionBloqueada:
            continue
        except (ErrorBoveda, OSError) as error:
            if boveda is None:
                raise
            print(f"[!] {error}")


# ---------------------------------------------------------------------------
# Línea de comandos
# ---------------------------------------------------------------------------

def crear_analizador() -> argparse.ArgumentParser:
    analizador = argparse.ArgumentParser(
        description="Gestor de contraseñas local y cifrado (educativo). "
                    "Sin comando, abre el menú.")
    analizador.add_argument("--boveda", type=Path, default=RUTA_BOVEDA, metavar="RUTA",
                            help="archivo de la bóveda (por defecto: %(default)s)")
    analizador.add_argument("--bloqueo", type=float, default=MINUTOS_BLOQUEO,
                            metavar="MINUTOS",
                            help="bloquea el menú tras estos minutos sin uso; "
                                 "0 lo desactiva (por defecto: %(default)s)")
    comandos = analizador.add_subparsers(dest="comando", metavar="comando")

    def comando(nombre: str, ayuda: str, accion, *argumentos: str):
        sub = comandos.add_parser(nombre, help=ayuda, description=ayuda)
        for argumento in argumentos:
            sub.add_argument(argumento)
        sub.set_defaults(accion=accion)
        return sub

    comando("agregar", "añade o actualiza una entrada",
            lambda b, a: accion_agregar(b, a.servicio), "servicio")
    comando("listar", "lista los servicios guardados",
            lambda b, a: accion_listar(b))
    comando("buscar", "busca por servicio o usuario",
            lambda b, a: accion_listar(b, a.texto), "texto")
    comando("ver", "muestra una contraseña",
            lambda b, a: accion_ver(b, a.servicio), "servicio")
    comando("eliminar", "elimina una entrada",
            lambda b, a: accion_eliminar(b, a.servicio), "servicio")
    comando("revisar", "busca contraseñas débiles o repetidas",
            lambda b, a: accion_revisar(b, a.filtradas)).add_argument(
        "--filtradas", action="store_true",
        help="consulta también Have I Been Pwned (usa internet)")
    comando("cambiar-maestra", "cambia la contraseña maestra",
            lambda b, a: accion_cambiar_maestra(b))
    comando("exportar", "guarda una copia cifrada con otra contraseña",
            lambda b, a: accion_exportar(b, a.archivo), "archivo")
    comando("importar", "incorpora las entradas de otra bóveda",
            lambda b, a: accion_importar(b, a.archivo, a.sobrescribir),
            "archivo").add_argument(
        "--sobrescribir", action="store_true",
        help="reemplaza los servicios que ya existan")
    generar = comando("generar", "genera una contraseña sin guardarla", None)
    generar.add_argument("--longitud", type=int, default=20)
    generar.add_argument("--sin-simbolos", action="store_true")
    return analizador


def main(argumentos: list[str] | None = None) -> int:
    for salida in (sys.stdout, sys.stderr):
        # Algunas consolas de Windows no admiten "✓" ni los bordes del menú.
        if hasattr(salida, "reconfigure"):
            salida.reconfigure(errors="replace")
    opciones = crear_analizador().parse_args(argumentos)
    ruta = opciones.boveda.expanduser()
    try:
        if opciones.comando is None:
            ejecutar_menu(ruta, max(opciones.bloqueo, 0))
        elif opciones.comando == "generar":
            print(generar_contrasena(opciones.longitud, not opciones.sin_simbolos))
        else:
            opciones.accion(abrir_o_crear(ruta), opciones)
    except (ErrorBoveda, OSError) as error:
        print(f"[!] {error}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\n[!] Interrumpido por el usuario.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
