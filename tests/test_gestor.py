"""Pruebas del gestor. Ejecutar con: python -m pytest"""

import io
import json
import os
import shutil
import sys
import time
import unicodedata
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import gestor_contrasenas as g

MAESTRA = "caballo lento mira ñandú"
OTRA = "tejado verde canta despacio"
V1 = Path(__file__).parent / "boveda_v1.json"  # creada con la primera versión
MAESTRA_V1 = "clave-de-prueba-ñ"


@pytest.fixture(autouse=True)
def sin_bloqueo(monkeypatch):
    monkeypatch.setattr(g, "bloqueo", g.Bloqueo())


@pytest.fixture
def boveda(tmp_path):
    b = g.Boveda.crear(tmp_path / "boveda.json", MAESTRA)
    b.guardar()
    b.poner("GitHub", "ana@example.com", "s3creta-Ñ")
    return b


@pytest.fixture
def ruta_v1(tmp_path):
    ruta = tmp_path / "boveda.json"
    shutil.copy(V1, ruta)
    return ruta


@pytest.fixture
def teclado(monkeypatch):
    """Simula lo que escribe el usuario, en orden."""
    def preparar(*respuestas):
        pendientes = list(respuestas)
        siguiente = lambda texto="": pendientes.pop(0)
        monkeypatch.setattr("builtins.input", siguiente)
        monkeypatch.setattr(g.getpass, "getpass", siguiente)
        return pendientes
    return preparar


# --- Formato y cifrado ------------------------------------------------------

def test_guardar_y_abrir(boveda):
    abierta = g.Boveda.abrir(boveda.ruta, MAESTRA)
    assert abierta.entradas["GitHub"]["usuario"] == "ana@example.com"
    assert abierta.entradas["GitHub"]["contrasena"] == "s3creta-Ñ"


def test_nada_queda_a_la_vista(boveda):
    contenido = boveda.ruta.read_text().lower()
    assert "github" not in contenido and "ana@" not in contenido


def test_maestra_incorrecta(boveda):
    with pytest.raises(g.ContrasenaIncorrecta):
        g.Boveda.abrir(boveda.ruta, "otra cosa distinta")


def test_archivo_modificado(boveda):
    documento = json.loads(boveda.ruta.read_text())
    datos = documento["datos"]
    documento["datos"] = datos[:60] + ("A" if datos[60] != "A" else "B") + datos[61:]
    boveda.ruta.write_text(json.dumps(documento))
    with pytest.raises(g.ContrasenaIncorrecta):
        g.Boveda.abrir(boveda.ruta, MAESTRA)


@pytest.mark.parametrize("contenido", ["", "[]", "{", "{}", '{"version": 2}',
                                       '{"version": 99}'])
def test_archivo_invalido(tmp_path, contenido):
    ruta = tmp_path / "b.json"
    ruta.write_text(contenido)
    with pytest.raises(g.ErrorBoveda):
        g.Boveda.abrir(ruta, MAESTRA)


def test_parametros_abusivos(boveda):
    documento = json.loads(boveda.ruta.read_text())
    documento["kdf"]["n"] = 2**30
    boveda.ruta.write_text(json.dumps(documento))
    with pytest.raises(g.ErrorBoveda, match="dañada"):
        g.Boveda.abrir(boveda.ruta, MAESTRA)


def test_maestra_con_otra_codificacion_unicode(boveda):
    descompuesta = unicodedata.normalize("NFD", MAESTRA)
    assert descompuesta != MAESTRA
    assert g.Boveda.abrir(boveda.ruta, descompuesta).entradas


@pytest.mark.skipif(os.name == "nt", reason="permisos POSIX")
def test_permisos_solo_para_el_usuario(boveda):
    assert boveda.ruta.stat().st_mode & 0o077 == 0


# --- Escritura segura -------------------------------------------------------

def test_fallo_al_escribir_conserva_todo(boveda, monkeypatch):
    antes = boveda.ruta.read_bytes()

    def falla(*_):
        raise OSError("disco lleno")
    monkeypatch.setattr(g.os, "replace", falla)
    with pytest.raises(OSError):
        boveda.poner("nuevo", "u", "c")
    assert boveda.ruta.read_bytes() == antes
    assert "nuevo" not in boveda.entradas
    assert [p.name for p in boveda.ruta.parent.iterdir()] == ["boveda.json"]


def test_no_pisa_cambios_de_otra_sesion(boveda):
    otra = g.Boveda.abrir(boveda.ruta, MAESTRA)
    otra.poner("banco", "ana", "x")
    with pytest.raises(g.ErrorBoveda, match="Otro programa"):
        boveda.poner("correo", "ana", "y")
    assert set(g.Boveda.abrir(boveda.ruta, MAESTRA).entradas) == {"GitHub", "banco"}


# --- Bóvedas de la primera versión ------------------------------------------

def test_migrar_v1(ruta_v1):
    original = ruta_v1.read_bytes()
    b = g.Boveda.abrir(ruta_v1, MAESTRA_V1)
    assert b.solo_lectura
    copia = b.migrar(MAESTRA_V1)
    assert copia.read_bytes() == original

    nueva = g.Boveda.abrir(ruta_v1, MAESTRA_V1)
    assert not nueva.solo_lectura
    assert nueva.entradas["github"]["contrasena"] == "a8#K2pLm9!nQ4xR7"
    assert nueva.entradas["Correo"]["contrasena"] == "contraseña ñandú"
    b.poner("otro", "u", "c")  # la sesión que migró puede seguir guardando


def test_v1_sin_migrar_no_se_toca(ruta_v1, teclado, capsys):
    original = ruta_v1.read_bytes()
    teclado(MAESTRA_V1, "n")
    assert g.main(["--boveda", str(ruta_v1), "ver", "github"]) == 0
    assert "a8#K2pLm9!nQ4xR7" in capsys.readouterr().out
    teclado(MAESTRA_V1, "n")
    assert g.main(["--boveda", str(ruta_v1), "eliminar", "github"]) == 1
    assert ruta_v1.read_bytes() == original


def test_v1_maestra_incorrecta(ruta_v1):
    with pytest.raises(g.ContrasenaIncorrecta):
        g.Boveda.abrir(ruta_v1, MAESTRA)


def test_v1_con_entrada_danada(ruta_v1, teclado, capsys):
    documento = json.loads(ruta_v1.read_text())
    documento["entradas"]["github"]["contrasena"] = "roto"
    ruta_v1.write_text(json.dumps(documento))
    original = ruta_v1.read_bytes()
    teclado(MAESTRA_V1, "")  # por defecto no migra si se perdería algo
    assert g.main(["--boveda", str(ruta_v1), "listar"]) == 0
    salida = capsys.readouterr().out
    assert "github" in salida and "dañadas" in salida
    assert ruta_v1.read_bytes() == original


def test_migrar_no_pisa_una_copia_anterior(ruta_v1):
    previa = ruta_v1.with_name("boveda.v1.json")
    previa.write_text("previa")
    g.Boveda.abrir(ruta_v1, MAESTRA_V1).migrar(MAESTRA_V1)
    assert previa.read_text() == "previa"


# --- Operaciones ------------------------------------------------------------

def test_cambiar_maestra(boveda):
    boveda.cambiar_maestra(OTRA)
    with pytest.raises(g.ContrasenaIncorrecta):
        g.Boveda.abrir(boveda.ruta, MAESTRA)
    boveda.poner("banco", "ana", "x")
    assert set(g.Boveda.abrir(boveda.ruta, OTRA).entradas) == {"GitHub", "banco"}


def test_exportar_e_importar(boveda, tmp_path, teclado):
    copia = str(tmp_path / "copia.json")
    ruta = str(boveda.ruta)
    teclado(MAESTRA, OTRA, OTRA)
    assert g.main(["--boveda", ruta, "exportar", copia]) == 0
    teclado(MAESTRA)
    assert g.main(["--boveda", ruta, "exportar", copia]) == 1  # no pisa archivos

    destino = g.Boveda.crear(tmp_path / "destino.json", MAESTRA)
    destino.guardar()
    destino.poner("GitHub", "propio", "propia")
    teclado(MAESTRA, OTRA)
    assert g.main(["--boveda", str(destino.ruta), "importar", copia]) == 0
    assert g.Boveda.abrir(destino.ruta, MAESTRA).entradas["GitHub"]["usuario"] == "propio"
    teclado(MAESTRA, OTRA)
    assert g.main(["--boveda", str(destino.ruta), "importar", copia,
                   "--sobrescribir"]) == 0
    assert g.Boveda.abrir(destino.ruta, MAESTRA).entradas["GitHub"]["contrasena"] == "s3creta-Ñ"


def test_resolver(boveda):
    boveda.poner("gitlab", "ana", "x")
    assert boveda.resolver("GITHUB") == "GitHub"
    assert boveda.resolver("lab") == "gitlab"
    with pytest.raises(g.ErrorBoveda, match="varios"):
        boveda.resolver("git")
    with pytest.raises(g.ErrorBoveda, match="No existe"):
        boveda.resolver("banco")


def test_agregar_actualiza_sin_duplicar(boveda, teclado):
    teclado("s", "", "n", "nueva clave")
    g.accion_agregar(boveda, "github")
    assert list(boveda.entradas) == ["GitHub"]
    assert boveda.entradas["GitHub"]["usuario"] == "ana@example.com"
    assert boveda.entradas["GitHub"]["contrasena"] == "nueva clave"


# --- Contraseñas ------------------------------------------------------------

def test_generar():
    for _ in range(200):
        c = g.generar_contrasena(8)
        assert len(c) == 8
        assert any(x in g.SIMBOLOS for x in c) and any(x.isdigit() for x in c)
    assert g.generar_contrasena(30, simbolos=False).isalnum()
    for longitud in (-5, 0, 7, 1000):
        with pytest.raises(g.ErrorBoveda):
            g.generar_contrasena(longitud)


@pytest.mark.parametrize("contrasena", ["", "12345678", "Password123!", "P@ssw0rd2024",
                                        "contraseña1234", "aaaaaaaaaaaaaaaaaaaa",
                                        "qwerty123456"])
def test_debiles(contrasena):
    assert g.fortaleza(contrasena) == "débil"


def test_fuertes():
    assert g.fortaleza(MAESTRA) == "fuerte"
    assert all(g.fortaleza(g.generar_contrasena(20)) == "fuerte" for _ in range(200))


def test_filtradas(monkeypatch):
    # SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    peticiones = []

    def responder(peticion, timeout):
        peticiones.append(peticion)
        return io.BytesIO(b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n"
                          b"00000000000000000000000000000000000:0")
    monkeypatch.setattr(g.urllib.request, "urlopen", responder)
    assert g.veces_filtrada("password") == 42
    assert g.veces_filtrada("otra") == 0
    assert peticiones[0].full_url == "https://api.pwnedpasswords.com/range/5BAA6"
    assert peticiones[0].data is None


def test_revisar():
    entrada = lambda c: {"usuario": "", "contrasena": c}
    fuerte, unica = g.generar_contrasena(), g.generar_contrasena()
    problemas = g.revisar({"a": entrada(fuerte), "b": entrada(fuerte),
                           "c": entrada("12345678"), "d": entrada(unica)})
    assert problemas == {"a": ["repetida en b"], "b": ["repetida en a"], "c": ["débil"]}


# --- Menú y bloqueo ---------------------------------------------------------

def test_menu_completo(tmp_path, teclado, capsys):
    ruta = tmp_path / "b.json"
    pendientes = teclado(
        "corta", "contraseña1234", MAESTRA, "distinta", MAESTRA, MAESTRA,
        "1", "github", "ana", "s", "cuatro", "20", "2", "3", "git", "7", "n",
        "8", MAESTRA, OTRA, OTRA, "99", "4", "github", "s", "0")
    assert g.main(["--boveda", str(ruta)]) == 0
    assert pendientes == []
    assert g.Boveda.abrir(ruta, OTRA).entradas == {}


def test_tres_intentos(boveda, teclado, capsys):
    teclado("a", "b", "c")
    assert g.main(["--boveda", str(boveda.ruta), "listar"]) == 1
    assert "Demasiados" in capsys.readouterr().err


def test_bloqueo_por_inactividad(boveda, monkeypatch, capsys):
    """Lo escrito tras vencer el plazo se descarta y se vuelve a pedir la maestra."""
    entradas = iter([("3", 0), ("github", 0.6), ("0", 0)])

    def lento(_):
        texto, espera = next(entradas)
        time.sleep(espera)
        return texto
    maestras = []
    monkeypatch.setattr("builtins.input", lento)
    monkeypatch.setattr(g.getpass, "getpass", lambda _: maestras.append(1) or MAESTRA)
    assert g.main(["--boveda", str(boveda.ruta), "--bloqueo", "0.005"]) == 0
    salida = capsys.readouterr().out
    assert "bloqueada por inactividad" in salida
    assert "s3creta-Ñ" not in salida
    assert len(maestras) == 2
